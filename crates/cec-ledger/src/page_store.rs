//! Bounded authenticated DATA pages. Public native history and writer-private
//! derived safety indexes use distinct context-bound namespaces and owning paths.
//! Private indexes require owner-only directories and OwnerReadOnly objects;
//! they are never public exports. Roots/decoded objects alone grant no ledger,
//! replay or signing authority. Do not store keys, notes or witnesses here.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub type Id = [u8; 32];
const SCHEMA: &str = "cec-public-chain-pages-v1";
const MAX_KEY: usize = 128;
const MAX_VALUE: usize = 1024 * 1024;
const MAX_OBJECT: usize = 2 * MAX_VALUE + 64 * 1024;
const MAX_PAGE_BYTES: usize = 2 * MAX_VALUE;
const FANOUT: usize = 32;
const MAX_DEPTH: u64 = 32;
const MAX_PAGE_ROWS: usize = 128;
const MAX_CACHE_ENCODED_BYTES: usize = 2 * 1024 * 1024;
// Only authenticated public applies coalesce already encoded missing objects.
const PUBLICATION_BATCH_OBJECTS: usize = 16;
const PUBLICATION_BATCH_BYTES: usize = 64 * 1024;
// Linux O_NOFOLLOW, without introducing another dependency. Other operating
// systems explicitly refuse this implementation instead of weakening opening.
#[cfg(target_os = "linux")]
const NOFOLLOW: i32 = 0x20000;
#[cfg(not(target_os = "linux"))]
const NOFOLLOW: i32 = 0;
static TEMPORARY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PublicationStage {
    Write,
    PartialWrite,
    PayloadWritten,
    Permissions,
    PermissionsSet,
    FileSync,
    FileSynced,
    WriterClosed,
    TemporaryDirectorySync,
    TemporaryDurable,
    Link,
    Published,
    Validated,
    Remove,
    AliasRemoved,
    DirectorySync,
    DirectorySynced,
    Acknowledged,
}
#[cfg(test)]
#[derive(Clone, Copy)]
enum TestFault {
    PartialError,
    ShortWrites,
    DirectoryError,
    Fail(PublicationStage),
    LinkCollision { corrupt: bool },
    Kill(PublicationStage),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Io,
    Bounds,
    Codec,
    Corrupt,
    Context,
    Cursor,
    Budget,
    Unsupported,
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context {
    pub network: Id,
    pub config: Id,
    pub genesis: Id,
    pub profile: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    Sparse,
    DenseU64 { first: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Reference {
    hash: Id,
    min: Vec<u8>,
    max: Vec<u8>,
    count: u64,
    depth: u64,
}

/// Serializable selection DATA. Decoding does not authenticate this root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Root {
    store: Id,
    context: Context,
    namespace: String,
    coverage: Coverage,
    generation: u64,
    index: Option<Reference>,
}
impl Root {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn count(&self) -> u64 {
        self.index.as_ref().map_or(0, |r| r.count)
    }
    pub fn commitment(&self) -> Id {
        digest(&self.encode())
    }
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(
            &json!({"schema":SCHEMA,"kind":"root","store":hex(&self.store),
            "context":context_value(self.context),"namespace":self.namespace,
            "coverage":coverage_value(self.coverage),"generation":self.generation,
            "index":self.index.as_ref().map(reference_value)}),
        )
        .expect("fixed root encoding")
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let value = decode_canonical(bytes)?;
        exact(
            &value,
            &[
                "schema",
                "kind",
                "store",
                "context",
                "namespace",
                "coverage",
                "generation",
                "index",
            ],
        )?;
        if text(&value, "schema")? != SCHEMA || text(&value, "kind")? != "root" {
            return Err(Error::Codec);
        }
        let namespace = text(&value, "namespace")?.to_owned();
        namespace_valid(&namespace)?;
        let root = Self {
            store: id(&value["store"])?,
            context: decode_context(&value["context"])?,
            namespace,
            coverage: decode_coverage(&value["coverage"])?,
            generation: number(&value, "generation")?,
            index: if value["index"].is_null() {
                None
            } else {
                Some(decode_reference(&value["index"])?)
            },
        };
        root.check()?;
        Ok(root)
    }
    fn check(&self) -> Result<()> {
        if let Some(reference) = &self.index {
            check_reference(reference, self.coverage)?;
            if let Coverage::DenseU64 { first } = self.coverage {
                if key_integer(&reference.min)? != first {
                    return Err(Error::Corrupt);
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Row {
    key: Vec<u8>,
    record: Id,
}
#[derive(Clone)]
enum Object {
    Record { key: Vec<u8>, value: Vec<u8> },
    Leaf(Vec<Row>),
    Branch(Vec<Reference>),
}

pub enum Change {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}
impl Change {
    fn key(&self) -> &[u8] {
        match self {
            Self::Put(key, _) | Self::Delete(key) => key,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Budget {
    pub changes: usize,
    pub new_bytes: u64,
    pub object_reads: u64,
    pub object_writes: u64,
}
impl Default for Budget {
    fn default() -> Self {
        Self {
            changes: 64,
            new_bytes: 64 * 1024 * 1024,
            object_reads: 8192,
            object_writes: 8192,
        }
    }
}

/// Fixed per-handle observations of existing operations. Wall intervals are
/// inclusive; exclusive intervals remove measured nested children. Logical I/O
/// counters remain in the work snapshot and do not describe device traffic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageStoreSpan {
    pub calls: u64,
    pub successes: u64,
    pub failures: u64,
    pub incomplete: u64,
    pub wall_ns: u64,
    pub exclusive_ns: u64,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageStoreObservation {
    pub encode_validate: PageStoreSpan,
    pub lookup_read: PageStoreSpan,
    pub publication_write: PageStoreSpan,
    pub file_sync: PageStoreSpan,
    pub directory_sync: PageStoreSpan,
}
#[derive(Clone, Copy)]
enum ObservationStage {
    EncodeValidate,
    LookupRead,
    PublicationWrite,
    FileSync,
    DirectorySync,
}
impl PageStoreObservation {
    fn span_mut(&mut self, stage: ObservationStage) -> &mut PageStoreSpan {
        match stage {
            ObservationStage::EncodeValidate => &mut self.encode_validate,
            ObservationStage::LookupRead => &mut self.lookup_read,
            ObservationStage::PublicationWrite => &mut self.publication_write,
            ObservationStage::FileSync => &mut self.file_sync,
            ObservationStage::DirectorySync => &mut self.directory_sync,
        }
    }
    fn exclusive_ns(&self) -> u64 {
        [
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
type Observations = std::sync::Arc<std::sync::Mutex<PageStoreObservation>>;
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
pub struct Work {
    pub object_reads: u64,
    /// Completed payload writes, including staged files before publication.
    pub object_writes: u64,
    pub temporary_files_created: u64,
    pub objects_published: u64,
    pub publication_reuses: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub serialized_bytes: u64,
    pub pages_decoded: u64,
    pub cache_hits: u64,
    pub cache_evictions: u64,
    /// Sum of encoded sizes of retained page objects, not measured heap usage.
    pub cache_encoded_bytes: u64,
    pub maximum_cache_encoded_bytes: u64,
    pub syncs: u64,
    pub file_sync_attempts: u64,
    pub file_syncs: u64,
    pub directory_sync_attempts: u64,
    pub directory_syncs: u64,
}

#[derive(Clone, Debug)]
pub struct Cursor {
    store: Id,
    context: Context,
    namespace: String,
    root: Id,
    generation: u64,
    prefix: Vec<u8>,
    after: Vec<u8>,
}
/// Conservative additional retained allocation and publication peak for a
/// finite sequence of point puts. This is encoder arithmetic, not a measured
/// filesystem or DB amplification claim. Old roots/objects remain retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PointUpdateResources {
    pub new_bytes: u64,
    pub peak_bytes: u64,
    pub new_objects: u64,
    pub peak_names: u64,
}
pub struct Page {
    pub rows: Vec<(Vec<u8>, Vec<u8>)>,
    pub next: Option<Cursor>,
}

pub use cec_crypto::tree_pages::{
    PublicationBudget, PublicationGrowth, PublicationPermit, ReadAccess, publication_budget,
};

struct PendingObject {
    object: Object,
    bytes: Vec<u8>,
    hash: Id,
}

/// Actual index visits/publication attempts consumed by one range operation.
/// This counts logical work even when cache hits or object reuse avoid I/O.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RangeWorkUsed {
    pub reads: u64,
    pub writes: u64,
}

// Local, unencoded work allowance; cached objects still consume one logical
// visit. Range operations never allocate an all-history visited-node set.
struct RangeWork {
    reads: u64,
    writes: u64,
}

pub struct PageStore {
    directory: PathBuf,
    store: Id,
    context: Context,
    namespace: String,
    coverage: Coverage,
    read_access: ReadAccess,
    cache: BTreeMap<Id, (Object, usize)>,
    order: VecDeque<Id>,
    work: Work,
    observations: Option<Observations>,
    turn: Option<(Work, Budget)>,
    publication_budget: Option<PublicationBudget>,
    pending: Vec<PendingObject>,
    pending_bytes: usize,
    #[cfg(test)]
    fault: Option<TestFault>,
    #[cfg(test)]
    publication_trace: Option<Vec<PublicationStage>>,
}
impl PageStore {
    pub fn publication_budget(&self) -> Option<PublicationBudget> {
        self.publication_budget.clone()
    }
    pub fn set_publication_budget(&mut self, budget: Option<PublicationBudget>) {
        self.publication_budget = budget;
    }

    pub fn open(
        directory: &Path,
        store: Id,
        context: Context,
        namespace: &str,
        coverage: Coverage,
    ) -> Result<Self> {
        Self::open_observed(directory, store, context, namespace, coverage, false)
    }
    pub fn open_observed(
        directory: &Path,
        store: Id,
        context: Context,
        namespace: &str,
        coverage: Coverage,
        observed: bool,
    ) -> Result<Self> {
        Self::open_observed_with_access(
            directory,
            store,
            context,
            namespace,
            coverage,
            observed,
            ReadAccess::SharedReadOnly,
        )
    }
    /// Explicit local ownership policy; existing objects are never chmodded.
    pub fn open_observed_with_access(
        directory: &Path,
        store: Id,
        context: Context,
        namespace: &str,
        coverage: Coverage,
        observed: bool,
        read_access: ReadAccess,
    ) -> Result<Self> {
        #[cfg(not(target_os = "linux"))]
        {
            return Err(Error::Unsupported);
        }
        namespace_valid(namespace)?;
        check_ancestors(directory)?;
        let existing = directory
            .ancestors()
            .find(|path| path.is_dir())
            .ok_or(Error::Io)?
            .to_path_buf();
        fs::create_dir_all(directory).map_err(|_| Error::Io)?;
        let objects = directory.join("objects");
        check_ancestors(&objects)?;
        fs::create_dir_all(&objects).map_err(|_| Error::Io)?;
        let mut work = Work::default();
        let observations: Option<Observations> = observed.then(Default::default);
        // Make all newly created directory bindings durable before returning.
        for path in objects.ancestors() {
            let mut guard = observations
                .as_ref()
                .map(|value| ObservationGuard::new(value, ObservationStage::DirectorySync));
            work.directory_sync_attempts += 1;
            let result = sync_directory(path);
            if let Some(guard) = &mut guard {
                guard.success = Some(result.is_ok());
            }
            result?;
            work.directory_syncs += 1;
            work.syncs += 1;
            if path == existing {
                break;
            }
        }
        Ok(Self {
            directory: objects,
            store,
            context,
            namespace: namespace.to_owned(),
            coverage,
            read_access,
            cache: BTreeMap::new(),
            order: VecDeque::new(),
            work,
            observations,
            turn: None,
            publication_budget: None,
            pending: Vec::new(),
            pending_bytes: 0,
            #[cfg(test)]
            fault: None,
            #[cfg(test)]
            publication_trace: None,
        })
    }
    pub fn empty_root(&self) -> Root {
        Root {
            store: self.store,
            context: self.context,
            namespace: self.namespace.clone(),
            coverage: self.coverage,
            generation: 0,
            index: None,
        }
    }
    /// Starts fresh opt-in aggregates for subsequent operations on this handle.
    pub fn enable_observations(&mut self) {
        self.observations = Some(Default::default());
    }
    pub fn observation(&self) -> Option<PageStoreObservation> {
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
    pub fn work(&self) -> Work {
        self.work
    }
    pub fn clear_cache(&mut self) {
        self.cache.clear();
        self.order.clear();
        self.work.cache_encoded_bytes = 0;
    }
    fn check_root(&self, root: &Root) -> Result<()> {
        if root.store != self.store
            || root.context != self.context
            || root.namespace != self.namespace
            || root.coverage != self.coverage
        {
            return Err(Error::Context);
        }
        root.check()
    }
    fn admission(&self, read: bool, write_bytes: usize) -> Result<()> {
        if let Some((start, budget)) = self.turn {
            let written = self.work.bytes_written - start.bytes_written + self.pending_bytes as u64;
            let objects = self.work.object_writes - start.object_writes + self.pending.len() as u64;
            if (read && self.work.object_reads - start.object_reads >= budget.object_reads)
                || (!read && objects >= budget.object_writes)
                || written > budget.new_bytes
                || (!read && (write_bytes as u64) > budget.new_bytes - written)
            {
                return Err(Error::Budget);
            }
        }
        Ok(())
    }
    /// Price point puts from this authenticated root without traversing history.
    /// New record bounds are caller-owned; existing leaf/branch references use
    /// the full codec MAX_KEY, so narrower new keys cannot underprice old rows.
    /// edit() emits at most two leaves, two branches per old level and one new
    /// root, plus one record. A split root has exactly two children and each
    /// subsequent point put adds at most one root child. Another depth increase
    /// needs FANOUT-1 further puts. Values are out-of-line records, so large
    /// replacements cannot cause byte-triggered index splits. Publication aliases
    /// are additional names; the checked MAX_DEPTH remains unchanged.
    pub fn point_update_resources(
        &self,
        root: &Root,
        updates: u64,
        key_bytes: usize,
        value_bytes: usize,
        allocation_unit: u64,
    ) -> Result<PointUpdateResources> {
        self.check_root(root)?;
        if key_bytes == 0 || key_bytes > MAX_KEY || value_bytes > MAX_VALUE || allocation_unit == 0
        {
            return Err(Error::Bounds);
        }
        let round = |bytes: usize| -> Result<u64> {
            u64::try_from(bytes)
                .map_err(|_| Error::Bounds)?
                .checked_add(allocation_unit - 1)
                .and_then(|n| n.checked_div(allocation_unit))
                .and_then(|n| n.checked_mul(allocation_unit))
                .ok_or(Error::Bounds)
        };
        let record = Object::Record {
            key: vec![255; key_bytes],
            value: vec![255; value_bytes],
        };
        let leaf = Object::Leaf(
            (0..FANOUT)
                .map(|_| Row {
                    key: vec![255; MAX_KEY],
                    record: [255; 32],
                })
                .collect(),
        );
        let branch = Object::Branch(
            (0..FANOUT)
                .map(|_| Reference {
                    hash: [255; 32],
                    min: vec![255; MAX_KEY],
                    max: vec![255; MAX_KEY],
                    count: u64::MAX,
                    depth: MAX_DEPTH,
                })
                .collect(),
        );
        let encoded = |object: &Object| {
            round(encode_object(object, self.store, self.context, &self.namespace).len())
        };
        let depth = root
            .index
            .as_ref()
            .map_or(0, |r| r.depth)
            .saturating_add(updates.div_ceil((FANOUT - 1) as u64))
            .min(MAX_DEPTH);
        let branches = depth
            .checked_mul(2)
            .and_then(|n| n.checked_add(1))
            .ok_or(Error::Bounds)?;
        let objects = branches.checked_add(3).ok_or(Error::Bounds)?;
        let per = encoded(&record)?
            .checked_add(encoded(&leaf)?.checked_mul(2).ok_or(Error::Bounds)?)
            .and_then(|n| n.checked_add(encoded(&branch).ok()?.checked_mul(branches)?))
            .ok_or(Error::Bounds)?;
        let new_bytes = per.checked_mul(updates).ok_or(Error::Bounds)?;
        let new_objects = objects.checked_mul(updates).ok_or(Error::Bounds)?;
        Ok(PointUpdateResources {
            new_bytes,
            new_objects,
            peak_bytes: new_bytes
                .checked_add(if updates == 0 { 0 } else { per })
                .ok_or(Error::Bounds)?,
            peak_names: new_objects
                .checked_add(if updates == 0 { 0 } else { objects })
                .ok_or(Error::Bounds)?,
        })
    }
    /// Return a new root after bounded COW updates. The old root stays usable.
    /// No latest-root pointer, pruning, wallet authority or replay token exists.
    pub fn apply(&mut self, root: &Root, changes: &[Change], budget: Budget) -> Result<Root> {
        self.check_root(root)?;
        if self.turn.is_some()
            || changes.is_empty()
            || changes.len() > budget.changes
            || budget.changes > 1024
        {
            return Err(Error::Budget);
        }
        let generation = root.generation.checked_add(1).ok_or(Error::Bounds)?;
        let mut input_bytes = 0u64;
        let mut seen = BTreeSet::new();
        for change in changes {
            let value_bytes = match change {
                Change::Put(_, value) => value.len(),
                Change::Delete(_) => 0,
            };
            input_bytes = input_bytes
                .checked_add(change.key().len() as u64)
                .and_then(|n| n.checked_add(value_bytes as u64))
                .ok_or(Error::Bounds)?;
            if input_bytes > budget.new_bytes {
                return Err(Error::Budget);
            }
            key_valid(change.key(), self.coverage)?;
            if !seen.insert(change.key()) {
                return Err(Error::Bounds);
            }
            if let Change::Put(_, value) = change {
                if value.len() > MAX_VALUE {
                    return Err(Error::Bounds);
                }
            }
        }
        self.turn = Some((self.work, budget));
        let result = (|| {
            let mut index = root.index.clone();
            for change in changes {
                let record = match change {
                    Change::Put(key, value) => Some(self.write(Object::Record {
                        key: key.clone(),
                        value: value.clone(),
                    })?),
                    Change::Delete(_) => None,
                };
                let references = if let Some(reference) = index.as_ref() {
                    self.edit(reference, change.key(), record)?
                } else if let Some(record) = record {
                    vec![self.write_leaf(vec![Row {
                        key: change.key().to_vec(),
                        record,
                    }])?]
                } else {
                    vec![]
                };
                index = match references.len() {
                    0 => None,
                    1 => Some(references[0].clone()),
                    _ => Some(self.write_branch(references)?),
                };
            }
            let next = Root {
                generation,
                index,
                ..root.clone()
            };
            next.check()?;
            self.flush_pending()?;
            Ok(next)
        })();
        // A failed plan is never a cache entry or a selected root. Durable
        // partial publications and their conservative admission remain retained.
        self.pending.clear();
        self.pending_bytes = 0;
        self.turn = None;
        result
    }
    fn edit(
        &mut self,
        reference: &Reference,
        key: &[u8],
        record: Option<Id>,
    ) -> Result<Vec<Reference>> {
        match self.read(reference)? {
            Object::Leaf(mut rows) => {
                match rows.binary_search_by(|row| row.key.as_slice().cmp(key)) {
                    Ok(index) => {
                        if let Some(record) = record {
                            rows[index].record = record;
                        } else {
                            rows.remove(index);
                        }
                    }
                    Err(index) => {
                        if let Some(record) = record {
                            rows.insert(
                                index,
                                Row {
                                    key: key.to_vec(),
                                    record,
                                },
                            );
                        }
                    }
                }
                if rows.is_empty() {
                    return Ok(vec![]);
                }
                if rows.len() <= FANOUT {
                    return Ok(vec![self.write_leaf(rows)?]);
                }
                let right = rows.split_off(rows.len() / 2);
                Ok(vec![self.write_leaf(rows)?, self.write_leaf(right)?])
            }
            Object::Branch(mut children) => {
                let index = children
                    .partition_point(|child| child.max.as_slice() < key)
                    .min(children.len() - 1);
                let replacement = self.edit(&children[index], key, record)?;
                children.splice(index..index + 1, replacement);
                if children.is_empty() {
                    return Ok(vec![]);
                }
                if children.len() == 1 {
                    return Ok(children);
                }
                if children.len() <= FANOUT {
                    return Ok(vec![self.write_branch(children)?]);
                }
                let right = children.split_off(children.len() / 2);
                Ok(vec![
                    self.write_branch(children)?,
                    self.write_branch(right)?,
                ])
            }
            Object::Record { .. } => Err(Error::Corrupt),
        }
    }
    /// Count index rows at or below `key`, without loading record payloads.
    /// Root/count DATA grants no replay authority. At most one boundary child
    /// per level is descended; whole-child counts are used only after reading
    /// and verifying that child's actual authenticated index object.
    pub fn count_leq(&mut self, root: &Root, key: &[u8]) -> Result<u64> {
        self.count_leq_bounded(root, key, (MAX_DEPTH + 1) * FANOUT as u64 + 1)
            .map(|(count, _)| count)
    }
    /// One rank traversal with a caller-owned logical allowance. A refusal
    /// consumes at most that allowance and returns no partial rank result.
    pub fn count_leq_bounded(
        &mut self,
        root: &Root,
        key: &[u8],
        read_limit: u64,
    ) -> Result<(u64, u64)> {
        self.check_root(root)?;
        key_valid(key, self.coverage)?;
        let allowed = read_limit.min((MAX_DEPTH + 1) * FANOUT as u64 + 1);
        let mut logical = RangeWork {
            reads: allowed,
            writes: 0,
        };
        let count = match &root.index {
            None => 0,
            Some(reference) => self.count_index_leq(reference, key, &mut logical)?,
        };
        Ok((count, allowed - logical.reads))
    }
    fn range_read(&mut self, reference: &Reference, work: &mut RangeWork) -> Result<Object> {
        // Physical I/O admission deliberately does not charge a cache hit.
        // This separate logical budget still charges every examined index.
        work.reads = work.reads.checked_sub(1).ok_or(Error::Budget)?;
        self.read(reference)
    }
    fn count_index_leq(
        &mut self,
        reference: &Reference,
        key: &[u8],
        work: &mut RangeWork,
    ) -> Result<u64> {
        let object = self.range_read(reference, work)?;
        if key < reference.min.as_slice() {
            return Ok(0);
        }
        if key >= reference.max.as_slice() {
            return Ok(reference.count);
        }
        match object {
            Object::Leaf(rows) => Ok(rows.partition_point(|row| row.key.as_slice() <= key) as u64),
            Object::Branch(children) => {
                let mut count = 0u64;
                for child in children {
                    if child.max.as_slice() <= key {
                        self.range_read(&child, work)?;
                        count = count.checked_add(child.count).ok_or(Error::Bounds)?;
                    } else {
                        if child.min.as_slice() <= key {
                            count = count
                                .checked_add(self.count_index_leq(&child, key, work)?)
                                .ok_or(Error::Bounds)?;
                        }
                        break;
                    }
                }
                Ok(count)
            }
            Object::Record { .. } => Err(Error::Corrupt),
        }
    }
    /// Split one sparse immutable index into <= pivot and > pivot roots. Only
    /// its boundary path is rewritten; the predecessor and every object remain.
    /// Generation advances on both results, including an empty/unchanged side.
    /// Logical index reads/writes consume budget even when cache/reuse avoids I/O.
    pub fn split_at(&mut self, root: &Root, pivot: &[u8], budget: Budget) -> Result<(Root, Root)> {
        self.split_at_counted(root, pivot, budget)
            .map(|(left, right, _)| (left, right))
    }
    /// Split and return actual logical work from the very same traversal and
    /// publication transaction. No second audit/traversal computes the bill.
    pub fn split_at_counted(
        &mut self,
        root: &Root,
        pivot: &[u8],
        budget: Budget,
    ) -> Result<(Root, Root, RangeWorkUsed)> {
        self.check_root(root)?;
        if self.coverage != Coverage::Sparse {
            return Err(Error::Unsupported);
        }
        key_valid(pivot, self.coverage)?;
        if self.turn.is_some() || budget.changes == 0 || budget.changes > 1024 {
            return Err(Error::Budget);
        }
        let generation = root.generation.checked_add(1).ok_or(Error::Bounds)?;
        self.turn = Some((self.work, budget));
        let mut logical = RangeWork {
            reads: budget.object_reads,
            writes: budget.object_writes,
        };
        let result = (|| {
            let (left, right) = match &root.index {
                Some(reference) => self.split_index(reference, pivot, &mut logical)?,
                None => (None, None),
            };
            let left = Root {
                generation,
                index: left,
                ..root.clone()
            };
            let right = Root {
                generation,
                index: right,
                ..root.clone()
            };
            left.check()?;
            right.check()?;
            self.flush_pending()?;
            Ok((left, right))
        })();
        // Same publication/failed-plan contract as apply: no selected root or
        // cached pending object survives a refused plan; durable partials remain.
        self.pending.clear();
        self.pending_bytes = 0;
        self.turn = None;
        result.map(|(left, right)| {
            (
                left,
                right,
                RangeWorkUsed {
                    reads: budget.object_reads - logical.reads,
                    writes: budget.object_writes - logical.writes,
                },
            )
        })
    }
    fn split_index(
        &mut self,
        reference: &Reference,
        pivot: &[u8],
        work: &mut RangeWork,
    ) -> Result<(Option<Reference>, Option<Reference>)> {
        let object = self.range_read(reference, work)?;
        if pivot < reference.min.as_slice() {
            return Ok((None, Some(reference.clone())));
        }
        if pivot >= reference.max.as_slice() {
            return Ok((Some(reference.clone()), None));
        }
        match object {
            Object::Leaf(mut rows) => {
                let cut = rows.partition_point(|row| row.key.as_slice() <= pivot);
                let right = rows.split_off(cut);
                let left = self.range_leaf(rows, work)?;
                let right = self.range_leaf(right, work)?;
                Ok((left, right))
            }
            Object::Branch(children) => {
                let mut left = Vec::with_capacity(FANOUT);
                let mut right = Vec::with_capacity(FANOUT);
                for child in children {
                    if child.max.as_slice() <= pivot {
                        self.range_read(&child, work)?;
                        left.push(child);
                    } else if child.min.as_slice() > pivot {
                        self.range_read(&child, work)?;
                        right.push(child);
                    } else {
                        let (l, r) = self.split_index(&child, pivot, work)?;
                        if let Some(l) = l {
                            left.push(l);
                        }
                        if let Some(r) = r {
                            right.push(r);
                        }
                    }
                }
                let left = self.range_branch(left, work)?;
                let right = self.range_branch(right, work)?;
                Ok((left, right))
            }
            Object::Record { .. } => Err(Error::Corrupt),
        }
    }
    fn range_leaf(&mut self, rows: Vec<Row>, work: &mut RangeWork) -> Result<Option<Reference>> {
        if rows.is_empty() {
            return Ok(None);
        }
        work.writes = work.writes.checked_sub(1).ok_or(Error::Budget)?;
        self.write_leaf(rows).map(Some)
    }
    fn range_branch(
        &mut self,
        mut children: Vec<Reference>,
        work: &mut RangeWork,
    ) -> Result<Option<Reference>> {
        match children.len() {
            0 => Ok(None),
            1 => Ok(children.pop()),
            _ => {
                work.writes = work.writes.checked_sub(1).ok_or(Error::Budget)?;
                self.write_branch(children).map(Some)
            }
        }
    }
    /// Greatest selected key at or below `key`, authenticating one index path
    /// and its record. Logical reads include cache hits; no partial result is
    /// returned on budget exhaustion. Outside queries still authenticate the
    /// root object before trusting its bounds.
    pub fn floor_bounded(
        &mut self,
        root: &Root,
        key: &[u8],
        read_limit: u64,
    ) -> Result<(Option<(Vec<u8>, Vec<u8>)>, u64)> {
        self.check_root(root)?;
        key_valid(key, self.coverage)?;
        let allowed = read_limit.min(MAX_DEPTH + 2);
        let mut work = RangeWork {
            reads: allowed,
            writes: 0,
        };
        let Some(mut reference) = root.index.clone() else {
            return Ok((None, 0));
        };
        loop {
            let object = self.range_read(&reference, &mut work)?;
            if key < reference.min.as_slice() {
                return Ok((None, allowed - work.reads));
            }
            match object {
                Object::Leaf(rows) => {
                    let index = rows.partition_point(|row| row.key.as_slice() <= key);
                    let row = rows
                        .get(index.checked_sub(1).ok_or(Error::Corrupt)?)
                        .ok_or(Error::Corrupt)?;
                    work.reads = work.reads.checked_sub(1).ok_or(Error::Budget)?;
                    let value = self.record(row.record, &row.key)?;
                    return Ok((Some((row.key.clone(), value)), allowed - work.reads));
                }
                Object::Branch(children) => {
                    let index = children.partition_point(|child| child.min.as_slice() <= key);
                    reference = children
                        .get(index.checked_sub(1).ok_or(Error::Corrupt)?)
                        .ok_or(Error::Corrupt)?
                        .clone();
                    // The next range_read compares this copied child's full
                    // metadata with its actual authenticated object.
                }
                Object::Record { .. } => return Err(Error::Corrupt),
            }
        }
    }
    pub fn get(&mut self, root: &Root, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.check_root(root)?;
        key_valid(key, self.coverage)?;
        let Some(mut reference) = root.index.clone() else {
            return Ok(None);
        };
        loop {
            if key < reference.min.as_slice() || key > reference.max.as_slice() {
                return Ok(None);
            }
            match self.read(&reference)? {
                Object::Leaf(rows) => {
                    return match rows.binary_search_by(|row| row.key.as_slice().cmp(key)) {
                        Ok(index) => Ok(Some(self.record(rows[index].record, key)?)),
                        Err(_) => Ok(None),
                    };
                }
                Object::Branch(children) => {
                    let index = children.partition_point(|child| child.max.as_slice() < key);
                    if index == children.len() || key < children[index].min.as_slice() {
                        return Ok(None);
                    }
                    reference = children[index].clone();
                }
                Object::Record { .. } => return Err(Error::Corrupt),
            }
        }
    }
    pub fn page(
        &mut self,
        root: &Root,
        prefix: &[u8],
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<Page> {
        self.check_root(root)?;
        if prefix.len() > MAX_KEY || limit == 0 || limit > MAX_PAGE_ROWS {
            return Err(Error::Bounds);
        }
        if let Some(cursor) = cursor {
            if cursor.store != self.store
                || cursor.context != self.context
                || cursor.namespace != self.namespace
                || cursor.root != root.commitment()
                || cursor.generation != root.generation
                || cursor.prefix != prefix
            {
                return Err(Error::Cursor);
            }
        }
        self.page_after(
            root,
            prefix,
            cursor.map(|cursor| cursor.after.as_slice()),
            limit,
        )
    }
    /// Bounded exclusive seek DATA, suitable for a durable application cursor.
    /// It grants no trust to a decoded root: the selected capability must bind
    /// that root, while this store checks context/namespace and every visited
    /// page/record exactly as the ordinary opaque-cursor page path does.
    pub fn page_after(
        &mut self,
        root: &Root,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Page> {
        self.check_root(root)?;
        if prefix.len() > MAX_KEY || limit == 0 || limit > MAX_PAGE_ROWS {
            return Err(Error::Bounds);
        }
        if let Some(after) = after {
            key_valid(after, self.coverage)?;
            if !after.starts_with(prefix) {
                return Err(Error::Cursor);
            }
        }
        let mut keys = Vec::with_capacity(limit + 1);
        if let Some(reference) = &root.index {
            // Even an exhausted exclusive cursor must not hide a missing or
            // corrupt selected root object behind authenticated range bounds.
            self.read(reference)?;
            self.seek(reference, prefix, after, limit + 1, &mut keys)?;
        }
        let mut rows = Vec::new();
        let mut bytes = 0usize;
        let mut more = keys.len() > limit;
        for row in keys.into_iter().take(limit) {
            let value = self.record(row.record, &row.key)?;
            let next = bytes
                .checked_add(row.key.len())
                .and_then(|n| n.checked_add(value.len()))
                .ok_or(Error::Bounds)?;
            if next > MAX_PAGE_BYTES {
                more = true;
                break;
            }
            bytes = next;
            rows.push((row.key, value));
        }
        let next = if more {
            Some(Cursor {
                store: self.store,
                context: self.context,
                namespace: self.namespace.clone(),
                root: root.commitment(),
                generation: root.generation,
                prefix: prefix.to_vec(),
                after: rows.last().ok_or(Error::Bounds)?.0.clone(),
            })
        } else {
            None
        };
        Ok(Page { rows, next })
    }
    fn seek(
        &mut self,
        reference: &Reference,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
        out: &mut Vec<Row>,
    ) -> Result<()> {
        let upper = prefix_upper(prefix);
        if out.len() >= limit
            || after.is_some_and(|after| reference.max.as_slice() <= after)
            || reference.max.as_slice() < prefix
            || upper.as_ref().is_some_and(|upper| reference.min >= *upper)
        {
            return Ok(());
        }
        match self.read(reference)? {
            Object::Leaf(rows) => {
                for row in rows {
                    if row.key.starts_with(prefix)
                        && after.is_none_or(|after| row.key.as_slice() > after)
                    {
                        out.push(row);
                        if out.len() >= limit {
                            break;
                        }
                    }
                }
            }
            Object::Branch(children) => {
                for child in children {
                    self.seek(&child, prefix, after, limit, out)?;
                    if out.len() >= limit {
                        break;
                    }
                }
            }
            Object::Record { .. } => return Err(Error::Corrupt),
        }
        Ok(())
    }
    fn record(&mut self, hash: Id, key: &[u8]) -> Result<Vec<u8>> {
        match self.load(hash)? {
            Object::Record { key: actual, value } if actual == key => Ok(value),
            _ => Err(Error::Corrupt),
        }
    }
    fn read(&mut self, reference: &Reference) -> Result<Object> {
        check_reference(reference, self.coverage)?;
        let object = self.load(reference.hash)?;
        let actual = self.reference(&object, reference.hash)?;
        if &actual != reference {
            return Err(Error::Corrupt);
        }
        Ok(object)
    }
    fn remember(&mut self, hash: Id, object: &Object, size: usize) {
        if matches!(object, Object::Record { .. }) || size > MAX_CACHE_ENCODED_BYTES {
            return;
        }
        if self.cache.contains_key(&hash) {
            return;
        }
        while self.work.cache_encoded_bytes + (size as u64) > MAX_CACHE_ENCODED_BYTES as u64 {
            if let Some(old) = self.order.pop_front() {
                if let Some((_, size)) = self.cache.remove(&old) {
                    self.work.cache_encoded_bytes -= size as u64;
                    self.work.cache_evictions += 1;
                }
            } else {
                break;
            }
        }
        self.cache.insert(hash, (object.clone(), size));
        self.order.push_back(hash);
        self.work.cache_encoded_bytes += size as u64;
        self.work.maximum_cache_encoded_bytes = self
            .work
            .maximum_cache_encoded_bytes
            .max(self.work.cache_encoded_bytes);
    }
    fn load(&mut self, hash: Id) -> Result<Object> {
        self.load_inner(hash, true)
    }
    fn load_inner(&mut self, hash: Id, include_pending: bool) -> Result<Object> {
        self.observe(ObservationStage::LookupRead, |this| {
            if include_pending {
                if let Some(pending) = this.pending.iter().find(|object| object.hash == hash) {
                    this.work.cache_hits += 1;
                    return Ok(pending.object.clone());
                }
            }
            if let Some((object, _)) = this.cache.get(&hash) {
                this.work.cache_hits += 1;
                return Ok(object.clone());
            }
            this.admission(true, 0)?;
            let path = this.directory.join(hex(&hash));
            let before = fs::symlink_metadata(&path).map_err(|_| Error::Io)?;
            if !before.is_file()
                || before.file_type().is_symlink()
                || before.len() > MAX_OBJECT as u64
                || before.permissions().mode() & 0o222 != 0
            {
                return Err(Error::Bounds);
            }
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(NOFOLLOW)
                .open(&path)
                .map_err(|_| Error::Io)?;
            let metadata = file.metadata().map_err(|_| Error::Io)?;
            if !metadata.is_file()
                || metadata.len() > MAX_OBJECT as u64
                || metadata.dev() != before.dev()
                || metadata.ino() != before.ino()
                || metadata.permissions().mode() & 0o222 != 0
            {
                return Err(Error::Corrupt);
            }
            this.work.object_reads += 1;
            let mut bytes = Vec::with_capacity(metadata.len() as usize);
            let result = Read::by_ref(&mut file)
                .take((MAX_OBJECT + 1) as u64)
                .read_to_end(&mut bytes);
            this.work.bytes_read += bytes.len() as u64;
            result.map_err(|_| Error::Io)?;
            let object = this.observe(ObservationStage::EncodeValidate, |this| {
                if bytes.len() > MAX_OBJECT || digest(&bytes) != hash {
                    return Err(Error::Corrupt);
                }
                decode_object(
                    &bytes,
                    this.store,
                    this.context,
                    &this.namespace,
                    this.coverage,
                )
            })?;
            if !matches!(object, Object::Record { .. }) {
                this.work.pages_decoded += 1;
            }
            this.remember(hash, &object, bytes.len());
            Ok(object)
        })
    }
    fn write(&mut self, object: Object) -> Result<Id> {
        self.observe(ObservationStage::PublicationWrite, |this| {
            let (bytes, hash) = this.observe(ObservationStage::EncodeValidate, |this| {
                let bytes = encode_object(&object, this.store, this.context, &this.namespace);
                this.work.serialized_bytes += bytes.len() as u64;
                if bytes.len() > MAX_OBJECT {
                    return Err(Error::Bounds);
                }
                let hash = digest(&bytes);
                Ok((bytes, hash))
            })?;
            let path = this.directory.join(hex(&hash));
            if path.symlink_metadata().is_ok() {
                this.verify_existing(hash, &bytes)?;
                // A prior publication may have failed after its final link. Reuse
                // cannot acknowledge that object until directory durability retries.
                this.sync_publication()?;
                this.work.publication_reuses += 1;
                #[cfg(test)]
                this.publication_event(PublicationStage::Acknowledged)?;
                return Ok(hash);
            }
            if this.pending.iter().any(|pending| pending.hash == hash) {
                this.work.publication_reuses += 1;
                return Ok(hash);
            }
            this.admission(false, bytes.len())?;
            if this.publication_budget.is_some() && this.turn.is_some() {
                if bytes.len() > PUBLICATION_BATCH_BYTES {
                    this.flush_pending()?;
                } else {
                    if this.pending.len() == PUBLICATION_BATCH_OBJECTS
                        || this.pending_bytes + bytes.len() > PUBLICATION_BATCH_BYTES
                    {
                        this.flush_pending()?;
                    }
                    this.pending_bytes += bytes.len();
                    this.pending.push(PendingObject {
                        object,
                        bytes,
                        hash,
                    });
                    return Ok(hash);
                }
            }
            let publication = publication_budget(&this.directory, this.publication_budget.clone());
            let permit = publication
                .as_ref()
                .map(|budget| {
                    budget(
                        &this.directory,
                        PublicationGrowth {
                            bytes: (bytes.len() as u64).checked_mul(2).ok_or(())?,
                            files: 2,
                            retained_bytes: i64::try_from(bytes.len()).map_err(|_| ())?,
                            retained_files: 1,
                            height: None,
                        },
                    )
                })
                .transpose()
                .map_err(|_| Error::Budget)?;
            this.publish_encoded(&object, &bytes, hash, permit.as_deref(), 0, 0)?;
            if let Some(p) = permit {
                p.published().map_err(|_| Error::Budget)?;
            }
            #[cfg(test)]
            this.publication_event(PublicationStage::Acknowledged)?;
            Ok(hash)
        })
    }
    // The caller owns the one admission/observer permit for this sequential
    // batch. Every object retains its original immutable publication protocol.
    fn publish_encoded(
        &mut self,
        object: &Object,
        bytes: &[u8],
        hash: Id,
        permit: Option<&dyn PublicationPermit>,
        base_bytes: i64,
        base_files: i64,
    ) -> Result<Id> {
        let path = self.directory.join(hex(&hash));
        let (temporary, mut file) = self.temporary()?;
        if let Some(p) = permit {
            p.materialized(base_bytes, base_files + 1)
                .map_err(|_| Error::Budget)?;
        }
        let mut offset = 0;
        let halfway = (bytes.len() / 2).max(1);
        while offset < bytes.len() {
            let end = if offset < halfway {
                halfway
            } else {
                bytes.len()
            };
            #[cfg(test)]
            let end = if matches!(self.fault, Some(TestFault::ShortWrites)) {
                end.min(offset + 7)
            } else {
                end
            };
            #[cfg(test)]
            self.publication_event(PublicationStage::Write)?;
            let size = file.write(&bytes[offset..end]).map_err(|_| Error::Io)?;
            if size == 0 {
                return Err(Error::Io);
            }
            offset += size;
            if let Some(p) = permit {
                p.materialized(base_bytes + offset as i64, base_files + 1)
                    .map_err(|_| Error::Budget)?;
            }
            self.work.bytes_written += size as u64;
            if offset == halfway {
                #[cfg(test)]
                self.publication_event(PublicationStage::PartialWrite)?;
            }
        }
        self.work.object_writes += 1;
        #[cfg(test)]
        self.publication_event(PublicationStage::PayloadWritten)?;
        // Linux sync_all covers completed payload AND inode metadata. Set
        // the immutable mode first so one full file sync covers both; mode
        // and close alone provide neither durability nor writer revocation.
        #[cfg(test)]
        self.publication_event(PublicationStage::Permissions)?;
        file.set_permissions(fs::Permissions::from_mode(self.read_access.mode()))
            .map_err(|_| Error::Io)?;
        #[cfg(test)]
        self.publication_event(PublicationStage::PermissionsSet)?;
        self.sync_file(&file)?;
        #[cfg(test)]
        self.publication_event(PublicationStage::FileSynced)?;
        // Own the sole writable descriptor and close it before publishing
        // any alias: changing permissions does not revoke an open writer.
        drop(file);
        #[cfg(test)]
        self.publication_event(PublicationStage::WriterClosed)?;
        self.sync_object_directory()?;
        #[cfg(test)]
        self.publication_event(PublicationStage::TemporaryDurable)?;
        // Same-filesystem hard linking atomically installs a complete immutable
        // object and refuses replacement. Earlier failures retain their reached
        // bytes/mode as evidence; only this call's verified temporary is retired.
        #[cfg(test)]
        self.publication_event(PublicationStage::Link)?;
        #[cfg(test)]
        if let Some(TestFault::LinkCollision { corrupt }) = self.fault {
            // Model a competing no-overwrite publisher between the initial
            // existence check and link. Production never creates this file.
            if corrupt {
                fs::write(&path, b"collision").map_err(|_| Error::Io)?;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o444))
                    .map_err(|_| Error::Io)?;
            } else {
                fs::hard_link(&temporary, &path).map_err(|_| Error::Io)?;
            }
        }
        match fs::hard_link(&temporary, &path) {
            Ok(()) => {
                self.work.objects_published += 1;
                if let Some(p) = permit {
                    p.materialized(base_bytes + 2 * bytes.len() as i64, base_files + 2)
                        .map_err(|_| Error::Budget)?;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Error::Io),
        }
        #[cfg(test)]
        self.publication_event(PublicationStage::Published)?;
        self.verify_existing(hash, bytes)?;
        #[cfg(test)]
        self.publication_event(PublicationStage::Validated)?;
        // The canonical page is exact and immutable. Retire only our temporary,
        // never an earlier failed publication or a caller-selected old page.
        #[cfg(test)]
        self.publication_event(PublicationStage::Remove)?;
        fs::remove_file(&temporary).map_err(|_| Error::Io)?;
        #[cfg(test)]
        self.publication_event(PublicationStage::AliasRemoved)?;
        // One directory sync commits both the canonical link and temporary
        // removal. Until it succeeds, an interruption can restore the alias;
        // keep the conservative materialized peak through that uncertainty.
        self.sync_publication()?;
        if let Some(p) = permit {
            p.materialized(base_bytes + bytes.len() as i64, base_files + 1)
                .map_err(|_| Error::Budget)?;
        }
        self.remember(hash, object, bytes.len());
        Ok(hash)
    }
    fn flush_pending(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let growth = PublicationGrowth {
            bytes: (self.pending_bytes as u64)
                .checked_mul(2)
                .ok_or(Error::Bounds)?,
            files: (self.pending.len() as u64) * 2,
            retained_bytes: self.pending_bytes as i64,
            retained_files: self.pending.len() as i64,
            height: None,
        };
        // No object path is created before this exact, bounded admission.
        let permit =
            self.publication_budget.as_ref().ok_or(Error::Budget)?(&self.directory, growth)
                .map_err(|_| Error::Budget)?;
        let pending = std::mem::take(&mut self.pending);
        self.pending_bytes = 0;
        let mut bytes = 0;
        let mut files = 0;
        for object in pending {
            self.publish_encoded(
                &object.object,
                &object.bytes,
                object.hash,
                Some(permit.as_ref()),
                bytes,
                files,
            )?;
            bytes += object.bytes.len() as i64;
            files += 1;
            #[cfg(test)]
            self.publication_event(PublicationStage::Acknowledged)?;
        }
        // Release the observer before any subsequent quota/journal operation.
        permit.published().map_err(|_| Error::Budget)
    }
    fn temporary(&mut self) -> Result<(PathBuf, File)> {
        for _ in 0..64 {
            let sequence = TEMPORARY_SEQUENCE
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                .map_err(|_| Error::Bounds)?;
            let epoch = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos());
            let path = self.directory.join(format!(
                ".publication-{}-{epoch}-{sequence}",
                std::process::id()
            ));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(NOFOLLOW)
                .open(&path)
            {
                Ok(file) => {
                    self.work.temporary_files_created += 1;
                    return Ok((path, file));
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(Error::Io),
            }
        }
        Err(Error::Budget)
    }
    fn verify_existing(&mut self, hash: Id, bytes: &[u8]) -> Result<()> {
        // Revalidate actual current bytes, even if a verified page is cached.
        self.cache
            .remove(&hash)
            .map(|(_, size)| self.work.cache_encoded_bytes -= size as u64);
        self.order.retain(|id| id != &hash);
        // Verification of an actual filesystem alias must never read the
        // provisional overlay, even if a competing path appeared during planning.
        let existing = self.load_inner(hash, false)?;
        self.observe(ObservationStage::EncodeValidate, |this| {
            if encode_object(&existing, this.store, this.context, &this.namespace) != bytes {
                return Err(Error::Corrupt);
            }
            Ok(())
        })
    }
    fn reference(&mut self, object: &Object, hash: Id) -> Result<Reference> {
        self.observe(ObservationStage::EncodeValidate, |this| {
            object_reference(object, hash, this.coverage)
        })
    }
    fn sync_file(&mut self, file: &File) -> Result<()> {
        self.observe(ObservationStage::FileSync, |this| {
            this.work.file_sync_attempts += 1;
            #[cfg(test)]
            this.publication_event(PublicationStage::FileSync)?;
            file.sync_all().map_err(|_| Error::Io)?;
            this.work.file_syncs += 1;
            this.work.syncs += 1;
            Ok(())
        })
    }
    fn sync_object_directory(&mut self) -> Result<()> {
        self.observe(ObservationStage::DirectorySync, |this| {
            this.work.directory_sync_attempts += 1;
            #[cfg(test)]
            this.publication_event(PublicationStage::TemporaryDirectorySync)?;
            sync_directory(&this.directory)?;
            this.work.directory_syncs += 1;
            this.work.syncs += 1;
            Ok(())
        })
    }
    fn sync_publication(&mut self) -> Result<()> {
        self.observe(ObservationStage::DirectorySync, |this| {
            this.work.directory_sync_attempts += 1;
            #[cfg(test)]
            this.publication_event(PublicationStage::DirectorySync)?;
            sync_directory(&this.directory)?;
            this.work.directory_syncs += 1;
            this.work.syncs += 1;
            #[cfg(test)]
            this.publication_event(PublicationStage::DirectorySynced)?;
            Ok(())
        })
    }
    #[cfg(test)]
    fn publication_event(&mut self, stage: PublicationStage) -> Result<()> {
        if let Some(trace) = &mut self.publication_trace {
            trace.push(stage);
        }
        match self.fault {
            Some(TestFault::Fail(boundary)) if stage == boundary => Err(Error::Io),
            Some(TestFault::PartialError) if stage == PublicationStage::PartialWrite => {
                Err(Error::Io)
            }
            Some(TestFault::DirectoryError) if stage == PublicationStage::DirectorySync => {
                Err(Error::Io)
            }
            Some(TestFault::Kill(boundary)) if stage == boundary => {
                unsafe extern "C" {
                    fn kill(pid: i32, signal: i32) -> i32;
                }
                // This hook is compiled only into the fixture, activated only
                // in its separately spawned child. It is an actual SIGKILL.
                unsafe {
                    kill(std::process::id() as i32, 9);
                }
                Err(Error::Io)
            }
            _ => Ok(()),
        }
    }
    fn write_leaf(&mut self, rows: Vec<Row>) -> Result<Reference> {
        let object = Object::Leaf(rows);
        self.reference(&object, [0; 32])?;
        let hash = self.write(object.clone())?;
        self.reference(&object, hash)
    }
    fn write_branch(&mut self, children: Vec<Reference>) -> Result<Reference> {
        let object = Object::Branch(children);
        self.reference(&object, [0; 32])?;
        let hash = self.write(object.clone())?;
        self.reference(&object, hash)
    }
}

fn digest(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(b"0123456789abcdef"[(byte >> 4) as usize]));
        out.push(char::from(b"0123456789abcdef"[(byte & 15) as usize]));
    }
    out
}
fn binary(value: &Value, maximum: usize) -> Result<Vec<u8>> {
    let encoded = value.as_str().ok_or(Error::Codec)?;
    if encoded.len() % 2 != 0 || encoded.len() / 2 > maximum {
        return Err(Error::Bounds);
    }
    let digit = |byte: u8| -> Result<u8> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(Error::Codec),
        }
    };
    encoded
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok(digit(pair[0])? * 16 + digit(pair[1])?))
        .collect()
}
fn id(value: &Value) -> Result<Id> {
    binary(value, 32)?.try_into().map_err(|_| Error::Codec)
}
fn exact(value: &Value, fields: &[&str]) -> Result<()> {
    let object = value.as_object().ok_or(Error::Codec)?;
    if object.len() != fields.len() || fields.iter().any(|field| !object.contains_key(*field)) {
        return Err(Error::Codec);
    }
    Ok(())
}
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key].as_str().ok_or(Error::Codec)
}
fn number(value: &Value, key: &str) -> Result<u64> {
    value[key].as_u64().ok_or(Error::Codec)
}
fn decode_canonical(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > MAX_OBJECT {
        return Err(Error::Bounds);
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| Error::Codec)?;
    if serde_json::to_vec(&value).map_err(|_| Error::Codec)? != bytes {
        return Err(Error::Codec);
    }
    Ok(value)
}
fn context_value(context: Context) -> Value {
    json!({"network":hex(&context.network),"config":hex(&context.config),"genesis":hex(&context.genesis),"profile":hex(&context.profile)})
}
fn decode_context(value: &Value) -> Result<Context> {
    exact(value, &["network", "config", "genesis", "profile"])?;
    Ok(Context {
        network: id(&value["network"])?,
        config: id(&value["config"])?,
        genesis: id(&value["genesis"])?,
        profile: id(&value["profile"])?,
    })
}
fn coverage_value(coverage: Coverage) -> Value {
    match coverage {
        Coverage::Sparse => json!({"kind":"sparse"}),
        Coverage::DenseU64 { first } => json!({"kind":"dense-u64","first":first}),
    }
}
fn decode_coverage(value: &Value) -> Result<Coverage> {
    match text(value, "kind")? {
        "sparse" => {
            exact(value, &["kind"])?;
            Ok(Coverage::Sparse)
        }
        "dense-u64" => {
            exact(value, &["kind", "first"])?;
            Ok(Coverage::DenseU64 {
                first: number(value, "first")?,
            })
        }
        _ => Err(Error::Codec),
    }
}
fn reference_value(reference: &Reference) -> Value {
    json!({"hash":hex(&reference.hash),"min":hex(&reference.min),"max":hex(&reference.max),"count":reference.count,"depth":reference.depth})
}
fn decode_reference(value: &Value) -> Result<Reference> {
    exact(value, &["hash", "min", "max", "count", "depth"])?;
    Ok(Reference {
        hash: id(&value["hash"])?,
        min: binary(&value["min"], MAX_KEY)?,
        max: binary(&value["max"], MAX_KEY)?,
        count: number(value, "count")?,
        depth: number(value, "depth")?,
    })
}
fn namespace_valid(namespace: &str) -> Result<()> {
    if namespace.is_empty()
        || namespace.len() > 64
        || !namespace.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_/".contains(&byte)
        })
    {
        return Err(Error::Context);
    }
    Ok(())
}
fn key_valid(key: &[u8], coverage: Coverage) -> Result<()> {
    if key.is_empty() || key.len() > MAX_KEY {
        return Err(Error::Bounds);
    }
    if matches!(coverage, Coverage::DenseU64 { .. }) && key.len() != 8 {
        return Err(Error::Bounds);
    }
    Ok(())
}
fn key_integer(key: &[u8]) -> Result<u64> {
    Ok(u64::from_be_bytes(
        key.try_into().map_err(|_| Error::Corrupt)?,
    ))
}
fn check_reference(reference: &Reference, coverage: Coverage) -> Result<()> {
    key_valid(&reference.min, coverage)?;
    key_valid(&reference.max, coverage)?;
    if reference.min > reference.max || reference.count == 0 || reference.depth > MAX_DEPTH {
        return Err(Error::Corrupt);
    }
    if matches!(coverage, Coverage::DenseU64 { .. })
        && key_integer(&reference.max)?
            .checked_sub(key_integer(&reference.min)?)
            .and_then(|n| n.checked_add(1))
            != Some(reference.count)
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}
fn object_reference(object: &Object, hash: Id, coverage: Coverage) -> Result<Reference> {
    let reference = match object {
        Object::Leaf(rows) => {
            if rows.is_empty()
                || rows.len() > FANOUT
                || rows.windows(2).any(|pair| pair[0].key >= pair[1].key)
            {
                return Err(Error::Corrupt);
            }
            for row in rows {
                key_valid(&row.key, coverage)?;
            }
            if matches!(coverage, Coverage::DenseU64 { .. })
                && rows.windows(2).any(|pair| {
                    key_integer(&pair[0].key)
                        .ok()
                        .and_then(|n| n.checked_add(1))
                        != key_integer(&pair[1].key).ok()
                })
            {
                return Err(Error::Corrupt);
            }
            Reference {
                hash,
                min: rows[0].key.clone(),
                max: rows.last().ok_or(Error::Corrupt)?.key.clone(),
                count: rows.len() as u64,
                depth: 0,
            }
        }
        Object::Branch(children) => {
            if children.len() < 2
                || children.len() > FANOUT
                || children.windows(2).any(|pair| pair[0].max >= pair[1].min)
            {
                return Err(Error::Corrupt);
            }
            for child in children {
                check_reference(child, coverage)?;
            }
            if matches!(coverage, Coverage::DenseU64 { .. })
                && children.windows(2).any(|pair| {
                    key_integer(&pair[0].max)
                        .ok()
                        .and_then(|n| n.checked_add(1))
                        != key_integer(&pair[1].min).ok()
                })
            {
                return Err(Error::Corrupt);
            }
            Reference {
                hash,
                min: children[0].min.clone(),
                max: children.last().ok_or(Error::Corrupt)?.max.clone(),
                count: children.iter().try_fold(0u64, |sum, child| {
                    sum.checked_add(child.count).ok_or(Error::Bounds)
                })?,
                depth: children
                    .iter()
                    .map(|child| child.depth)
                    .max()
                    .ok_or(Error::Corrupt)?
                    .checked_add(1)
                    .ok_or(Error::Bounds)?,
            }
        }
        Object::Record { .. } => return Err(Error::Corrupt),
    };
    check_reference(&reference, coverage)?;
    Ok(reference)
}
fn encode_object(object: &Object, store: Id, context: Context, namespace: &str) -> Vec<u8> {
    let (kind, body) = match object {
        Object::Record { key, value } => ("record", json!({"key":hex(key),"value":hex(value)})),
        Object::Leaf(rows) => (
            "leaf",
            json!({"rows":rows.iter().map(|row|json!({"key":hex(&row.key),"record":hex(&row.record)})).collect::<Vec<_>>()}),
        ),
        Object::Branch(children) => (
            "branch",
            json!({"children":children.iter().map(reference_value).collect::<Vec<_>>()}),
        ),
    };
    serde_json::to_vec(&json!({"schema":SCHEMA,"store":hex(&store),"context":context_value(context),"namespace":namespace,"kind":kind,"body":body})).expect("fixed object encoding")
}
fn decode_object(
    bytes: &[u8],
    store: Id,
    context: Context,
    namespace: &str,
    coverage: Coverage,
) -> Result<Object> {
    let value = decode_canonical(bytes)?;
    exact(
        &value,
        &["schema", "store", "context", "namespace", "kind", "body"],
    )?;
    if text(&value, "schema")? != SCHEMA
        || id(&value["store"])? != store
        || decode_context(&value["context"])? != context
        || text(&value, "namespace")? != namespace
    {
        return Err(Error::Context);
    }
    let body = &value["body"];
    let object = match text(&value, "kind")? {
        "record" => {
            exact(body, &["key", "value"])?;
            let key = binary(&body["key"], MAX_KEY)?;
            key_valid(&key, coverage)?;
            Object::Record {
                key,
                value: binary(&body["value"], MAX_VALUE)?,
            }
        }
        "leaf" => {
            exact(body, &["rows"])?;
            let rows = body["rows"].as_array().ok_or(Error::Codec)?;
            if rows.len() > FANOUT {
                return Err(Error::Bounds);
            }
            Object::Leaf(
                rows.iter()
                    .map(|row| {
                        exact(row, &["key", "record"])?;
                        Ok(Row {
                            key: binary(&row["key"], MAX_KEY)?,
                            record: id(&row["record"])?,
                        })
                    })
                    .collect::<Result<_>>()?,
            )
        }
        "branch" => {
            exact(body, &["children"])?;
            let children = body["children"].as_array().ok_or(Error::Codec)?;
            if children.len() > FANOUT {
                return Err(Error::Bounds);
            }
            Object::Branch(
                children
                    .iter()
                    .map(decode_reference)
                    .collect::<Result<_>>()?,
            )
        }
        _ => return Err(Error::Codec),
    };
    if !matches!(object, Object::Record { .. }) {
        object_reference(&object, digest(bytes), coverage)?;
    }
    Ok(object)
}
fn prefix_upper(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut upper = prefix.to_vec();
    while let Some(last) = upper.pop() {
        if last != 255 {
            upper.push(last + 1);
            return Some(upper);
        }
    }
    None
}
fn check_ancestors(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::Context);
    }
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => return Err(Error::Io),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::Io),
        }
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<()> {
    let before = fs::symlink_metadata(path).map_err(|_| Error::Io)?;
    if !before.is_dir() || before.file_type().is_symlink() {
        return Err(Error::Io);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW | 0x10000)
        .open(path)
        .map_err(|_| Error::Io)?;
    let after = file.metadata().map_err(|_| Error::Io)?;
    if !after.is_dir() || before.dev() != after.dev() || before.ino() != after.ino() {
        return Err(Error::Io);
    }
    file.sync_all().map_err(|_| Error::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "cec-public-page-fixture-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn store(&self, store: u8, coverage: Coverage) -> PageStore {
            PageStore::open(
                &self.0,
                [store; 32],
                context(),
                "committed-public-index",
                coverage,
            )
            .unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn point_update_resource_estimate_covers_maximum_keys_splits_and_cow() {
        use std::os::unix::fs::MetadataExt;
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let mut root = store.empty_root();
        let quote = store
            .point_update_resources(&root, 80, MAX_KEY, 32, 4096)
            .unwrap();
        let old = root.clone();
        for ordinal in 0..80u64 {
            let mut key = vec![255; MAX_KEY];
            key[..8].copy_from_slice(&ordinal.to_be_bytes());
            root = store
                .apply(&root, &[Change::Put(key, vec![255; 32])], Budget::default())
                .unwrap();
        }
        let metadata = fs::read_dir(&store.directory)
            .unwrap()
            .map(|entry| entry.unwrap().metadata().unwrap())
            .collect::<Vec<_>>();
        let allocated = metadata.iter().map(|m| m.blocks() * 512).sum::<u64>();
        assert!(allocated <= quote.new_bytes);
        assert!(metadata.len() as u64 <= quote.new_objects);
        assert!(root.count() == 80 && old.count() == 0);
        let before = fs::read_dir(&store.directory).unwrap().count();
        assert!(
            store
                .point_update_resources(&root, u64::MAX, MAX_KEY, 32, 4096)
                .is_err()
        );
        assert!(
            store
                .point_update_resources(&root, 1, MAX_KEY + 1, 32, 4096)
                .is_err()
        );
        assert_eq!(fs::read_dir(&store.directory).unwrap().count(), before);
    }
    #[test]
    fn point_update_quote_covers_full_root_split_and_large_value_replacement() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let make_key = |n: u64| {
            let mut k = vec![255; MAX_KEY];
            k[..8].copy_from_slice(&n.to_be_bytes());
            k
        };
        let mut leaves = Vec::new();
        let mut ordinal = 0u64;
        for leaf in 0..FANOUT {
            let mut rows = Vec::new();
            for _ in 0..if leaf + 1 == FANOUT { FANOUT } else { 1 } {
                let key = make_key(ordinal);
                ordinal += 1;
                let record = store
                    .write(Object::Record {
                        key: key.clone(),
                        value: vec![7; 32],
                    })
                    .unwrap();
                rows.push(Row { key, record });
            }
            leaves.push(store.write_leaf(rows).unwrap());
        }
        let mut root = Root {
            index: Some(store.write_branch(leaves).unwrap()),
            ..store.empty_root()
        };
        assert_eq!(root.index.as_ref().unwrap().depth, 1);
        let replacement = Change::Put(make_key(ordinal - 1), vec![8; MAX_VALUE]);
        let quote = store
            .point_update_resources(&root, 1, MAX_KEY, MAX_VALUE, 4096)
            .unwrap();
        let before = store.work();
        root = store
            .apply(
                &root,
                &[replacement],
                Budget {
                    changes: 1,
                    new_bytes: quote.new_bytes,
                    object_reads: 8192,
                    object_writes: quote.new_objects,
                },
            )
            .unwrap();
        let after = store.work();
        assert_eq!(root.index.as_ref().unwrap().depth, 1);
        assert!(after.serialized_bytes - before.serialized_bytes <= quote.new_bytes);
        assert!(after.object_writes - before.object_writes <= quote.new_objects);
        for count in [1usize, 6, 31, 32] {
            let changes = (0..count)
                .map(|_| {
                    let key = make_key(ordinal);
                    ordinal += 1;
                    Change::Put(key, vec![9; 32])
                })
                .collect::<Vec<_>>();
            let quote = store
                .point_update_resources(&root, count as u64, MAX_KEY, 32, 4096)
                .unwrap();
            let before = store.work();
            let old_depth = root.index.as_ref().unwrap().depth;
            root = store
                .apply(
                    &root,
                    &changes,
                    Budget {
                        changes: count,
                        new_bytes: quote.new_bytes,
                        object_reads: 8192,
                        object_writes: quote.new_objects,
                    },
                )
                .unwrap();
            let after = store.work();
            assert!(
                root.index.as_ref().unwrap().depth
                    <= old_depth + (count as u64).div_ceil((FANOUT - 1) as u64)
            );
            assert!(after.serialized_bytes - before.serialized_bytes <= quote.new_bytes);
            assert!(after.object_writes - before.object_writes <= quote.new_objects);
        }
        assert_eq!(root.index.as_ref().unwrap().depth, 2);
        assert_eq!(
            store.get(&root, &make_key(62)).unwrap().unwrap().len(),
            MAX_VALUE
        );
    }
    #[test]
    fn explicit_owner_readonly_preserves_canonical_bytes_and_readers() {
        let shared = Fixture::new();
        let private = Fixture::new();
        let mut shared_store = shared.store(1, Coverage::Sparse);
        let mut private_store = PageStore::open_observed_with_access(
            &private.0,
            [1; 32],
            context(),
            "committed-public-index",
            Coverage::Sparse,
            false,
            ReadAccess::OwnerReadOnly,
        )
        .unwrap();
        let changes = [Change::Put(vec![1], vec![9])];
        let shared_root = shared_store
            .apply(&shared_store.empty_root(), &changes, Budget::default())
            .unwrap();
        let private_root = private_store
            .apply(&private_store.empty_root(), &changes, Budget::default())
            .unwrap();
        assert_eq!(shared_root.encode(), private_root.encode());
        let objects = |store: &PageStore, mode| {
            let mut out = BTreeMap::new();
            for entry in fs::read_dir(&store.directory).unwrap() {
                let entry = entry.unwrap();
                let metadata = entry.metadata().unwrap();
                assert_eq!(metadata.mode() & 0o777, mode);
                assert_eq!(metadata.nlink(), 1);
                assert_eq!(entry.file_name().len(), 64);
                out.insert(entry.file_name(), fs::read(entry.path()).unwrap());
            }
            assert!(!out.is_empty());
            out
        };
        assert_eq!(
            objects(&shared_store, 0o444),
            objects(&private_store, 0o400)
        );
        drop(private_store);
        // The retained native reader contract accepts owner-only immutable
        // objects, including when a caller uses the unchanged public default.
        let mut reopened = private.store(1, Coverage::Sparse);
        assert_eq!(reopened.get(&private_root, &[1]).unwrap(), Some(vec![9]));
        assert_eq!(objects(&reopened, 0o400), objects(&shared_store, 0o444));
    }
    #[test]
    fn native_publication_precharge_refuses_before_any_path_and_reuse_is_free() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let before = fs::read_dir(&store.directory).unwrap().count();
        store.set_publication_budget(Some(std::sync::Arc::new(|_, _| Err(()))));
        assert!(matches!(
            store.write(Object::Record {
                key: b"key".to_vec(),
                value: b"value".to_vec()
            }),
            Err(Error::Budget)
        ));
        assert_eq!(fs::read_dir(&store.directory).unwrap().count(), before);
        struct Permit;
        impl PublicationPermit for Permit {
            fn materialized(&self, _: i64, _: i64) -> std::result::Result<(), ()> {
                Ok(())
            }
            fn published(self: Box<Self>) -> std::result::Result<(), ()> {
                Ok(())
            }
        }
        let charged = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let tracked = charged.clone();
        store.set_publication_budget(Some(std::sync::Arc::new(move |_, growth| {
            assert_eq!(growth.files, 2);
            assert_eq!(growth.retained_files, 1);
            assert_eq!(growth.bytes as i64, 2 * growth.retained_bytes);
            tracked.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(Permit))
        })));
        let object = Object::Record {
            key: b"key".to_vec(),
            value: b"value".to_vec(),
        };
        let id = store.write(object.clone()).unwrap();
        assert_eq!(fs::read_dir(&store.directory).unwrap().count(), before + 1);
        assert_eq!(store.write(object).unwrap(), id);
        assert_eq!(charged.load(Ordering::Relaxed), 1);
    }
    #[derive(Default)]
    struct BatchState {
        growth: Vec<PublicationGrowth>,
        events: Vec<(i64, i64)>,
        completed: u64,
        active: bool,
        fail_files: Option<i64>,
    }
    fn directory_footprint(directory: &Path) -> (i64, i64) {
        fs::read_dir(directory)
            .unwrap()
            .fold((0, 0), |(bytes, files), entry| {
                let metadata = entry.unwrap().metadata().unwrap();
                assert!(metadata.is_file());
                (bytes + metadata.len() as i64, files + 1)
            })
    }
    struct BatchPermit {
        state: std::sync::Arc<std::sync::Mutex<BatchState>>,
        directory: PathBuf,
        baseline: (i64, i64),
        retained: (i64, i64),
    }
    impl PublicationPermit for BatchPermit {
        fn materialized(&self, bytes: i64, files: i64) -> std::result::Result<(), ()> {
            let actual = directory_footprint(&self.directory);
            assert_eq!(
                (actual.0 - self.baseline.0, actual.1 - self.baseline.1),
                (bytes, files)
            );
            let mut state = self.state.lock().unwrap();
            state.events.push((bytes, files));
            if state.fail_files == Some(files) {
                Err(())
            } else {
                Ok(())
            }
        }
        fn published(self: Box<Self>) -> std::result::Result<(), ()> {
            let actual = directory_footprint(&self.directory);
            assert_eq!(
                (actual.0 - self.baseline.0, actual.1 - self.baseline.1),
                self.retained
            );
            let mut state = self.state.lock().unwrap();
            assert_eq!(state.events.last(), Some(&self.retained));
            state.completed += 1;
            Ok(())
        }
    }
    impl Drop for BatchPermit {
        fn drop(&mut self) {
            self.state.lock().unwrap().active = false;
        }
    }
    fn batch_budget(state: &std::sync::Arc<std::sync::Mutex<BatchState>>) -> PublicationBudget {
        let state = state.clone();
        std::sync::Arc::new(move |directory, growth| {
            let mut current = state.lock().unwrap();
            assert!(!current.active, "nested publication admission");
            current.active = true;
            assert!(growth.files <= 2 * PUBLICATION_BATCH_OBJECTS as u64);
            assert!(growth.bytes <= 2 * PUBLICATION_BATCH_BYTES as u64 || growth.files == 2);
            current.growth.push(growth);
            drop(current);
            Ok(Box::new(BatchPermit {
                state: state.clone(),
                directory: directory.to_owned(),
                baseline: directory_footprint(directory),
                retained: (growth.retained_bytes, growth.retained_files),
            }))
        })
    }
    #[test]
    fn public_batch_refusal_and_pending_inner_bounds_create_no_paths() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let empty = store.empty_root();
        store.set_publication_budget(Some(std::sync::Arc::new(|_, growth| {
            assert_eq!(growth.files, 4); // already encoded record + leaf, both aliases
            Err(())
        })));
        assert_eq!(
            store.apply(&empty, &[put(0)], Budget::default()),
            Err(Error::Budget)
        );
        assert_eq!(fs::read_dir(&store.directory).unwrap().count(), 0);
        assert!(store.pending.is_empty());
        let state = Default::default();
        store.set_publication_budget(Some(batch_budget(&state)));
        assert_eq!(
            store.apply(
                &empty,
                &[put(0)],
                Budget {
                    object_writes: 1,
                    ..Budget::default()
                }
            ),
            Err(Error::Budget)
        );
        let record = Object::Record {
            key: key(0),
            value: b"public-row-0".to_vec(),
        };
        let bytes = encode_object(&record, store.store, store.context, &store.namespace).len();
        assert_eq!(
            store.apply(
                &empty,
                &[put(0)],
                Budget {
                    new_bytes: bytes as u64,
                    ..Budget::default()
                }
            ),
            Err(Error::Budget)
        );
        assert_eq!(fs::read_dir(&store.directory).unwrap().count(), 0);
        assert!(state.lock().unwrap().growth.is_empty());
        let root = store
            .apply(
                &empty,
                &[put(0)],
                Budget {
                    object_writes: 2,
                    ..Budget::default()
                },
            )
            .unwrap();
        assert_eq!(
            store.get(&root, &key(0)).unwrap(),
            Some(b"public-row-0".to_vec())
        );
        assert_eq!(state.lock().unwrap().growth.len(), 1);
    }
    #[test]
    fn public_batch_exact_encoded_byte_boundary_and_pending_cannot_verify_disk() {
        let plain_fixture = Fixture::new();
        let mut plain = plain_fixture.store(1, Coverage::Sparse);
        let old = plain.empty_root();
        let start = plain.work.bytes_written;
        plain.apply(&old, &[put(0)], Budget::default()).unwrap();
        let exact = plain.work.bytes_written - start;
        for allowance in [exact - 1, exact] {
            let fixture = Fixture::new();
            let mut store = fixture.store(1, Coverage::Sparse);
            let state = Default::default();
            store.set_publication_budget(Some(batch_budget(&state)));
            let result = store.apply(
                &store.empty_root(),
                &[put(0)],
                Budget {
                    new_bytes: allowance,
                    ..Budget::default()
                },
            );
            if allowance < exact {
                assert_eq!(result, Err(Error::Budget));
                assert_eq!(fs::read_dir(&store.directory).unwrap().count(), 0);
                assert!(state.lock().unwrap().growth.is_empty());
            } else {
                result.unwrap();
                let state = state.lock().unwrap();
                assert_eq!(state.growth.len(), 1);
                assert_eq!(state.growth[0].bytes, exact * 2);
                assert_eq!(state.growth[0].files, 4);
                assert_eq!(state.growth[0].retained_bytes, exact as i64);
                assert_eq!(state.growth[0].retained_files, 2);
            }
        }
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        store.set_publication_budget(Some(batch_budget(&Default::default())));
        store.turn = Some((store.work, Budget::default()));
        let object = Object::Record {
            key: key(0),
            value: b"public-row-0".to_vec(),
        };
        let hash = store.write(object.clone()).unwrap();
        let bytes = encode_object(&object, store.store, store.context, &store.namespace);
        assert!(matches!(store.load(hash).unwrap(), Object::Record { .. }));
        let path = store.directory.join(hex(&hash));
        fs::write(&path, b"corrupt").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(store.verify_existing(hash, &bytes).is_err());
    }
    #[test]
    fn public_batch_hashes_old_roots_reuse_and_bounded_singletons_match_ordinary() {
        let plain_fixture = Fixture::new();
        let public_fixture = Fixture::new();
        let mut plain = plain_fixture.store(1, Coverage::Sparse);
        let mut public = public_fixture.store(1, Coverage::Sparse);
        let old = populate(&mut plain, 2);
        let public_old = populate(&mut public, 2);
        assert_eq!(old, public_old);
        let state = Default::default();
        public.set_publication_budget(Some(batch_budget(&state)));
        let changes = (2..26).map(put).collect::<Vec<_>>();
        let next = plain.apply(&old, &changes, Budget::default()).unwrap();
        let public_next = public
            .apply(&public_old, &changes, Budget::default())
            .unwrap();
        assert_eq!(next.encode(), public_next.encode());
        for n in 0..27 {
            assert_eq!(
                plain.get(&old, &key(n)).unwrap(),
                public.get(&public_old, &key(n)).unwrap()
            );
            assert_eq!(
                plain.get(&next, &key(n)).unwrap(),
                public.get(&public_next, &key(n)).unwrap()
            );
        }
        let count = state.lock().unwrap().growth.len();
        assert!(count > 1);
        assert!(count < public.work.object_writes as usize);
        assert_eq!(
            public
                .apply(&public_old, &changes, Budget::default())
                .unwrap(),
            public_next
        );
        assert_eq!(state.lock().unwrap().growth.len(), count);
        let large = [Change::Put(
            key(30),
            vec![0x31; PUBLICATION_BATCH_BYTES + 1],
        )];
        assert_eq!(
            plain.apply(&next, &large, Budget::default()).unwrap(),
            public
                .apply(&public_next, &large, Budget::default())
                .unwrap()
        );
        assert!(
            state
                .lock()
                .unwrap()
                .growth
                .iter()
                .any(
                    |growth| growth.bytes > 2 * PUBLICATION_BATCH_BYTES as u64 && growth.files == 2
                )
        );
        for entry in fs::read_dir(&plain.directory).unwrap() {
            let entry = entry.unwrap();
            assert_eq!(entry.file_name().len(), 64);
            assert_eq!(entry.metadata().unwrap().nlink(), 1);
            assert_eq!(
                fs::read(entry.path()).unwrap(),
                fs::read(public.directory.join(entry.file_name())).unwrap()
            );
        }
        assert_eq!(plain.work.object_writes, public.work.object_writes);
        assert_eq!(plain.work.bytes_written, public.work.bytes_written);
        assert_eq!(plain.work.file_syncs, public.work.file_syncs);
        drop(public);
        let mut reopened = public_fixture.store(1, Coverage::Sparse);
        assert_eq!(
            reopened.get(&public_next, &key(25)).unwrap(),
            Some(b"public-row-25".to_vec())
        );
        assert_eq!(reopened.get(&public_old, &key(2)).unwrap(), None);
    }
    #[test]
    fn public_batch_link_refusal_retains_aliases_floor_and_reopens_without_pending_nodes() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let old = populate(&mut store, 1);
        let before = fs::read_dir(&store.directory).unwrap().count();
        let state = std::sync::Arc::new(std::sync::Mutex::new(BatchState {
            fail_files: Some(2),
            ..Default::default()
        }));
        store.set_publication_budget(Some(batch_budget(&state)));
        assert_eq!(
            store.apply(&old, &[put(1)], Budget::default()),
            Err(Error::Budget)
        );
        assert_eq!(fs::read_dir(&store.directory).unwrap().count(), before + 2);
        assert!(store.pending.is_empty());
        assert_eq!(store.get(&old, &key(1)).unwrap(), None);
        let growth = state.lock().unwrap().growth[0];
        assert_eq!(growth.files, 4);
        assert_eq!(state.lock().unwrap().completed, 0);
        assert_eq!(state.lock().unwrap().events.last().unwrap().1, 2);
        drop(store);
        let mut reopened = fixture.store(1, Coverage::Sparse);
        assert_eq!(
            reopened.get(&old, &key(0)).unwrap(),
            Some(b"public-row-0".to_vec())
        );
        state.lock().unwrap().fail_files = None;
        reopened.set_publication_budget(Some(batch_budget(&state)));
        let next = reopened.apply(&old, &[put(1)], Budget::default()).unwrap();
        assert_eq!(
            reopened.get(&next, &key(1)).unwrap(),
            Some(b"public-row-1".to_vec())
        );
        let state = state.lock().unwrap();
        // The refused link's peak reservation is not refunded; its exact
        // canonical record is synced and reused, and only the missing leaf
        // needs a new reservation on retry. Its earlier alias remains evidence.
        assert_eq!(state.growth[0].files, 4);
        assert_eq!(state.growth[1].files, 2);
        assert_eq!(state.completed, 1);
    }
    fn context() -> Context {
        Context {
            network: [1; 32],
            config: [2; 32],
            genesis: [3; 32],
            profile: [4; 32],
        }
    }
    fn key(n: u64) -> Vec<u8> {
        n.to_be_bytes().to_vec()
    }
    fn put(n: u64) -> Change {
        Change::Put(key(n), format!("public-row-{n}").into_bytes())
    }
    fn populate(store: &mut PageStore, count: u64) -> Root {
        let mut root = store.empty_root();
        for start in (0..count).step_by(64) {
            let changes = (start..count.min(start + 64)).map(put).collect::<Vec<_>>();
            root = store.apply(&root, &changes, Budget::default()).unwrap();
        }
        root
    }
    fn replace_bytes(path: &Path, bytes: &[u8]) {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o444)).unwrap();
    }
    #[test]
    fn observations_preserve_roots_records_and_work() {
        let plain_fixture = Fixture::new();
        let observed_fixture = Fixture::new();
        let mut plain = plain_fixture.store(1, Coverage::Sparse);
        let mut observed = PageStore::open_observed(
            &observed_fixture.0,
            [1; 32],
            context(),
            "committed-public-index",
            Coverage::Sparse,
            true,
        )
        .unwrap();
        let plain_root = populate(&mut plain, 2);
        let observed_root = populate(&mut observed, 2);
        assert_eq!(plain.observation(), None);
        assert_eq!(plain_root.encode(), observed_root.encode());
        assert_eq!(plain.work(), observed.work());
        for n in 0..3 {
            assert_eq!(
                plain.get(&plain_root, &key(n)).unwrap(),
                observed.get(&observed_root, &key(n)).unwrap()
            );
        }
        let observation = observed.observation().unwrap();
        assert_eq!(
            observation.file_sync.calls,
            observed.work().file_sync_attempts
        );
        assert_eq!(
            observation.directory_sync.calls,
            observed.work().directory_sync_attempts
        );
        assert_eq!(observation.publication_write.failures, 0);
        assert_eq!(observation.publication_write.incomplete, 0);
        assert!(observation.encode_validate.calls > 0);
    }
    #[test]
    fn observation_reimport_validates_reuses_and_syncs_objects() {
        let fixture = Fixture::new();
        let mut first = fixture.store(1, Coverage::Sparse);
        let expected = populate(&mut first, 2);
        drop(first);
        let mut second = fixture.store(1, Coverage::Sparse);
        second.enable_observations();
        let actual = populate(&mut second, 2);
        assert_eq!(actual.encode(), expected.encode());
        assert_eq!(second.work().objects_published, 0);
        assert_eq!(second.work().object_writes, 0);
        assert_eq!(second.work().publication_reuses, 4);
        assert!(second.work().object_reads > 0);
        assert!(second.observation().unwrap().encode_validate.calls > 0);
        assert!(second.observation().unwrap().directory_sync.calls > 0);
    }
    #[test]
    fn observations_count_partial_publication_failure_without_success() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        store.enable_observations();
        store.fault = Some(TestFault::PartialError);
        assert_eq!(
            store
                .apply(&store.empty_root(), &[put(0)], Budget::default())
                .err(),
            Some(Error::Io)
        );
        let observation = store.observation().unwrap();
        assert_eq!(observation.publication_write.calls, 1);
        assert_eq!(observation.publication_write.failures, 1);
        assert_eq!(observation.publication_write.successes, 0);
        assert_eq!(observation.publication_write.incomplete, 0);
        assert!(store.work().bytes_written > 0);
        assert_eq!(store.work().objects_published, 0);
    }
    #[test]
    fn observation_aggregate_excludes_nested_time_and_marks_omitted_tail() {
        let observations: Observations = Default::default();
        let mut parent = ObservationGuard::new(&observations, ObservationStage::PublicationWrite);
        let mut child = ObservationGuard::new(&observations, ObservationStage::LookupRead);
        child.success = Some(true);
        drop(child);
        parent.success = Some(true);
        drop(parent);
        drop(ObservationGuard::new(
            &observations,
            ObservationStage::EncodeValidate,
        ));
        let result = *observations.lock().unwrap();
        assert_eq!(
            result.publication_write.wall_ns,
            result.publication_write.exclusive_ns + result.lookup_read.wall_ns
        );
        assert_eq!(result.encode_validate.incomplete, 1);
        assert_eq!(result.encode_validate.successes, 0);
        assert_eq!(result.encode_validate.failures, 0);
        assert_eq!(
            std::mem::size_of::<PageStoreObservation>(),
            5 * std::mem::size_of::<PageStoreSpan>()
        );
    }
    #[test]
    fn strict_root_and_object_codecs_reject_unknown_duplicate_noncanonical_bytes() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let root = populate(&mut store, 2);
        let encoded = root.encode();
        assert_eq!(Root::decode(&encoded).unwrap(), root);
        let mut value: Value = serde_json::from_slice(&encoded).unwrap();
        value["unknown"] = json!(1);
        assert_eq!(
            Root::decode(&serde_json::to_vec(&value).unwrap()),
            Err(Error::Codec)
        );
        let mut whitespace = encoded.clone();
        whitespace.push(b'\n');
        assert_eq!(Root::decode(&whitespace), Err(Error::Codec));
        let duplicate = String::from_utf8(encoded.clone()).unwrap().replacen(
            "\"generation\":1",
            "\"generation\":1,\"generation\":1",
            1,
        );
        assert_eq!(Root::decode(duplicate.as_bytes()), Err(Error::Codec));
        let reference = root.index.unwrap();
        let path = store.directory.join(hex(&reference.hash));
        let bytes = fs::read(path).unwrap();
        let mut value: Value = serde_json::from_slice(&bytes).unwrap();
        value["extra"] = json!(0);
        assert!(matches!(
            decode_object(
                &serde_json::to_vec(&value).unwrap(),
                store.store,
                store.context,
                &store.namespace,
                store.coverage
            ),
            Err(Error::Codec)
        ));
    }
    #[test]
    fn copy_on_write_update_delete_and_reopen_preserve_prior_root_bytes() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let old = populate(&mut store, 100);
        let old_bytes = old.encode();
        let next = store
            .apply(
                &old,
                &[
                    Change::Put(key(10), b"updated-public".to_vec()),
                    Change::Delete(key(11)),
                    put(100),
                ],
                Budget::default(),
            )
            .unwrap();
        assert_eq!(
            store.get(&old, &key(10)).unwrap(),
            Some(b"public-row-10".to_vec())
        );
        assert_eq!(
            store.get(&next, &key(10)).unwrap(),
            Some(b"updated-public".to_vec())
        );
        assert!(store.get(&next, &key(11)).unwrap().is_none());
        assert!(store.get(&old, &key(11)).unwrap().is_some());
        drop(store);
        let mut reopen = fixture.store(1, Coverage::Sparse);
        assert_eq!(
            reopen
                .get(&Root::decode(&old_bytes).unwrap(), &key(10))
                .unwrap(),
            Some(b"public-row-10".to_vec())
        );
        assert_eq!(
            reopen.get(&next, &key(10)).unwrap(),
            Some(b"updated-public".to_vec())
        );
    }
    #[test]
    fn cursors_bind_exact_root_store_namespace_generation_and_prefix() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let root = populate(&mut store, 100);
        let cursor = store.page(&root, &[], None, 2).unwrap().next.unwrap();
        let next = store.apply(&root, &[put(100)], Budget::default()).unwrap();
        assert!(matches!(
            store.page(&next, &[], Some(&cursor), 2),
            Err(Error::Cursor)
        ));
        assert!(matches!(
            store.page(&root, &[0], Some(&cursor), 2),
            Err(Error::Cursor)
        ));
        // Same generation and similar row population cannot transfer cursors.
        let other = Fixture::new();
        let mut foreign = other.store(2, Coverage::Sparse);
        let foreign_root = populate(&mut foreign, 100);
        assert_eq!(foreign_root.generation(), root.generation());
        assert!(matches!(
            foreign.page(&foreign_root, &[], Some(&cursor), 2),
            Err(Error::Cursor)
        ));
        let alternate = store
            .apply(
                &root,
                &[Change::Put(key(0), b"different".to_vec())],
                Budget::default(),
            )
            .unwrap();
        let cursor_next = store.page(&next, &[], None, 2).unwrap().next.unwrap();
        assert_eq!(alternate.generation(), next.generation());
        assert!(matches!(
            store.page(&alternate, &[], Some(&cursor_next), 2),
            Err(Error::Cursor)
        ));
    }
    #[test]
    fn ordered_bounded_pages_cover_every_row_once_and_prefix_seek() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let root = populate(&mut store, 257);
        let mut cursor = None;
        let mut actual = Vec::new();
        loop {
            let page = store.page(&root, &[], cursor.as_ref(), 7).unwrap();
            assert!(page.rows.len() <= 7);
            actual.extend(
                page.rows
                    .into_iter()
                    .map(|(key, _)| key_integer(&key).unwrap()),
            );
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(actual, (0..257).collect::<Vec<_>>());
        let mut root = store.empty_root();
        root = store
            .apply(
                &root,
                &[
                    Change::Put(b"aa/one".to_vec(), vec![1]),
                    Change::Put(b"ab/one".to_vec(), vec![2]),
                    Change::Put(b"aa/two".to_vec(), vec![3]),
                ],
                Budget::default(),
            )
            .unwrap();
        let page = store.page(&root, b"aa/", None, 10).unwrap();
        assert_eq!(
            page.rows
                .iter()
                .map(|(key, _)| key.clone())
                .collect::<Vec<_>>(),
            vec![b"aa/one".to_vec(), b"aa/two".to_vec()]
        );
        assert!(page.next.is_none());
    }
    #[test]
    fn durable_after_data_seeks_without_loading_skipped_rows_and_keeps_binding() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let root = populate(&mut store, 257);
        drop(store);
        let mut cold = fixture.store(1, Coverage::Sparse);
        let before = cold.work();
        let page = cold
            .page_after(&root, &key(0)[..7], Some(&key(250)), 3)
            .unwrap();
        assert_eq!(
            page.rows
                .iter()
                .map(|(k, _)| key_integer(k).unwrap())
                .collect::<Vec<_>>(),
            vec![251, 252, 253]
        );
        assert!(page.next.is_some());
        assert!(cold.work().pages_decoded - before.pages_decoded <= 4);
        assert!(
            cold.page_after(&root, b"foreign/", Some(&key(250)), 3)
                .is_err()
        );
        assert!(
            cold.page_after(&root, &[], Some(&vec![0; MAX_KEY + 1]), 3)
                .is_err()
        );
        assert!(cold.page_after(&root, &[], None, 0).is_err());
        let mut other = fixture.store(2, Coverage::Sparse);
        assert!(other.page_after(&root, &[], Some(&key(250)), 3).is_err());
    }
    #[test]
    fn durable_after_data_missing_root_refuses_instead_of_returning_absence() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let root = populate(&mut store, 2);
        let object = root.index.as_ref().unwrap().hash;
        fs::rename(
            store.directory.join(hex(&object)),
            fixture.0.join("missing-root-evidence"),
        )
        .unwrap();
        drop(store);
        let mut cold = fixture.store(1, Coverage::Sparse);
        assert!(cold.page_after(&root, &[], Some(&key(0)), 1).is_err());
        assert!(cold.page_after(&root, &[], Some(&key(99)), 1).is_err());
    }
    #[test]
    fn missing_substituted_and_symlink_objects_fail_instead_of_authenticated_absence() {
        for fault in 0..3 {
            let fixture = Fixture::new();
            let mut store = fixture.store(1, Coverage::Sparse);
            let root = populate(&mut store, 2);
            store.clear_cache();
            let reference = root.index.as_ref().unwrap();
            let path = store.directory.join(hex(&reference.hash));
            match fault {
                0 => fs::remove_file(&path).unwrap(),
                1 => replace_bytes(&path, b"{}"),
                _ => {
                    let target = fixture.0.join("public-target");
                    fs::write(&target, b"public-only").unwrap();
                    fs::remove_file(&path).unwrap();
                    std::os::unix::fs::symlink(&target, &path).unwrap();
                }
            }
            assert!(store.get(&root, &key(0)).is_err());
        }
    }
    #[test]
    fn wrong_reference_count_and_range_refuse_loaded_page() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let root = populate(&mut store, 2);
        let mut count = root.clone();
        count.index.as_mut().unwrap().count += 1;
        assert_eq!(store.get(&count, &key(0)), Err(Error::Corrupt));
        let mut range = root.clone();
        range.index.as_mut().unwrap().max = key(9);
        assert_eq!(store.get(&range, &key(0)), Err(Error::Corrupt));
    }
    #[test]
    fn dense_u64_coverage_detects_gap_omission_and_count_even_with_valid_new_hash() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::DenseU64 { first: 0 });
        let root = populate(&mut store, 64);
        assert!(matches!(
            store.apply(&root, &[Change::Delete(key(1))], Budget::default()),
            Err(Error::Corrupt)
        ));
        assert!(store.get(&root, &key(1)).unwrap().is_some());
        let children = match store.read(root.index.as_ref().unwrap()).unwrap() {
            Object::Branch(children) => children,
            _ => panic!("split tree"),
        };
        let mut omitted = children.clone();
        omitted.remove(1);
        // General sparse maps can have gaps. Dense sequences must bind every
        // position, not just a convenient asserted count alongside a hash.
        assert!(object_reference(&Object::Branch(omitted), [0; 32], store.coverage).is_err());
        let mut wrong = children;
        wrong[0].count += 1;
        assert!(object_reference(&Object::Branch(wrong), [0; 32], store.coverage).is_err());
    }
    #[test]
    fn branch_omission_under_pinned_root_cannot_hide_page_by_substitution() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let root = populate(&mut store, 100);
        store.clear_cache();
        let reference = root.index.as_ref().unwrap();
        let path = store.directory.join(hex(&reference.hash));
        let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        value["body"]["children"].as_array_mut().unwrap().remove(1);
        replace_bytes(&path, &serde_json::to_vec(&value).unwrap());
        assert_eq!(store.get(&root, &key(20)), Err(Error::Corrupt));
    }
    #[test]
    fn per_turn_resource_failures_preserve_selected_old_view_and_are_not_lifetime_caps() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let root = populate(&mut store, 100);
        let budget = Budget {
            object_writes: 0,
            ..Budget::default()
        };
        assert!(matches!(
            store.apply(&root, &[put(100)], budget),
            Err(Error::Budget)
        ));
        assert!(store.get(&root, &key(99)).unwrap().is_some());
        assert!(store.get(&root, &key(100)).unwrap().is_none());
        assert!(matches!(
            store.apply(&root, &[put(100), put(100)], Budget::default()),
            Err(Error::Bounds)
        ));
        let next = store.apply(&root, &[put(100)], Budget::default()).unwrap();
        assert_eq!(next.count(), 101);
    }
    #[test]
    fn large_history_point_and_page_access_are_bounded_and_count_actual_io() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let root = populate(&mut store, 2050);
        store.clear_cache();
        let before = store.work();
        assert!(store.get(&root, &key(2049)).unwrap().is_some());
        let after = store.work();
        assert!(after.object_reads - before.object_reads <= MAX_DEPTH + 2);
        assert!(after.bytes_read > before.bytes_read);
        let before = store.work();
        let page = store.page(&root, &[], None, 3).unwrap();
        assert_eq!(page.rows.len(), 3);
        let after = store.work();
        assert!(after.object_reads - before.object_reads <= MAX_DEPTH + 5);
        assert!(after.maximum_cache_encoded_bytes <= MAX_CACHE_ENCODED_BYTES as u64);
        assert!(after.serialized_bytes > 0);
        assert!(after.bytes_written > 0);
        assert!(after.syncs > 0);
        let before = store.work();
        assert!(store.get(&root, &key(2049)).unwrap().is_some());
        assert!(store.work().cache_hits > before.cache_hits);
    }
    #[test]
    fn page_byte_bound_and_all_ff_prefix_never_skip_returned_row() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let root = store
            .apply(
                &store.empty_root(),
                &[
                    Change::Put(vec![255, 1], vec![1; MAX_VALUE]),
                    Change::Put(vec![255, 2], vec![2; MAX_VALUE]),
                    Change::Put(vec![255, 3], vec![3; MAX_VALUE]),
                ],
                Budget::default(),
            )
            .unwrap();
        let first = store.page(&root, &[255], None, 3).unwrap();
        assert_eq!(first.rows.len(), 1);
        let second = store.page(&root, &[255], first.next.as_ref(), 3).unwrap();
        assert_eq!(second.rows[0].0, vec![255, 2]);
        let third = store.page(&root, &[255], second.next.as_ref(), 3).unwrap();
        assert_eq!(third.rows[0].0, vec![255, 3]);
        assert!(third.next.is_none());
    }
    #[test]
    fn foreign_namespace_context_and_symlink_ancestor_refuse() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let root = populate(&mut store, 1);
        let mut foreign = root.clone();
        foreign.context.profile = [99; 32];
        assert_eq!(store.get(&foreign, &key(0)), Err(Error::Context));
        foreign = root.clone();
        foreign.namespace = "other".to_owned();
        assert_eq!(store.get(&foreign, &key(0)), Err(Error::Context));
        let link = fixture.0.join("link");
        std::os::unix::fs::symlink(&fixture.0, &link).unwrap();
        assert!(matches!(
            PageStore::open(&link, [1; 32], context(), "public", Coverage::Sparse),
            Err(Error::Io)
        ));
    }

    fn publication_paths(store: &PageStore) -> Vec<PathBuf> {
        fs::read_dir(&store.directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".publication-")
            })
            .collect()
    }
    fn row_object(store: &PageStore, n: u64) -> (Id, Vec<u8>) {
        let object = Object::Record {
            key: key(n),
            value: format!("public-row-{n}").into_bytes(),
        };
        let bytes = encode_object(&object, store.store, store.context, &store.namespace);
        (digest(&bytes), bytes)
    }
    #[test]
    fn partial_write_keeps_evidence_outside_final_hash_and_exact_retry_succeeds() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let old = populate(&mut store, 1);
        let (hash, bytes) = row_object(&store, 1);
        let before = publication_paths(&store).len();
        store.fault = Some(TestFault::PartialError);
        assert!(matches!(
            store.apply(&old, &[put(1)], Budget::default()),
            Err(Error::Io)
        ));
        assert!(!store.directory.join(hex(&hash)).exists());
        let evidence = publication_paths(&store);
        assert_eq!(evidence.len(), before + 1);
        assert!(
            evidence
                .iter()
                .any(|path| fs::metadata(path).unwrap().len() < bytes.len() as u64)
        );
        assert!(store.get(&old, &key(0)).unwrap().is_some());
        assert!(store.get(&old, &key(1)).unwrap().is_none());
        store.fault = None;
        let next = store.apply(&old, &[put(1)], Budget::default()).unwrap();
        assert_eq!(fs::read(store.directory.join(hex(&hash))).unwrap(), bytes);
        assert!(store.get(&next, &key(1)).unwrap().is_some());
        assert!(evidence.iter().all(|path| path.exists()));
        assert_eq!(publication_paths(&store).len(), evidence.len());
    }
    #[test]
    fn repeated_short_writes_finish_exact_bytes_before_publication() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let (hash, bytes) = row_object(&store, 0);
        store.fault = Some(TestFault::ShortWrites);
        let root = store
            .apply(&store.empty_root(), &[put(0)], Budget::default())
            .unwrap();
        assert_eq!(fs::read(store.directory.join(hex(&hash))).unwrap(), bytes);
        assert_eq!(
            store.get(&root, &key(0)).unwrap(),
            Some(b"public-row-0".to_vec())
        );
        assert!(store.work.bytes_written >= bytes.len() as u64);
    }
    #[test]
    fn single_full_file_sync_covers_payload_and_mode_before_closed_writer_publication() {
        use PublicationStage::*;
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        store.enable_observations();
        store.publication_trace = Some(Vec::new());
        let before = store.work();
        let object = Object::Record {
            key: key(0),
            value: b"public-row-0".to_vec(),
        };
        let hash = store.write(object.clone()).unwrap();
        assert_eq!(
            store.publication_trace.as_ref().unwrap(),
            &[
                Write,
                PartialWrite,
                Write,
                PayloadWritten,
                Permissions,
                PermissionsSet,
                FileSync,
                FileSynced,
                WriterClosed,
                TemporaryDirectorySync,
                TemporaryDurable,
                Link,
                Published,
                Validated,
                Remove,
                AliasRemoved,
                DirectorySync,
                DirectorySynced,
                Acknowledged,
            ]
        );
        let after = store.work();
        assert_eq!(after.file_sync_attempts - before.file_sync_attempts, 1);
        assert_eq!(after.file_syncs - before.file_syncs, 1);
        assert_eq!(
            after.directory_sync_attempts - before.directory_sync_attempts,
            2
        );
        assert_eq!(after.directory_syncs - before.directory_syncs, 2);
        assert_eq!(after.object_writes - before.object_writes, 1);
        assert_eq!(after.objects_published - before.objects_published, 1);
        let final_meta = fs::metadata(store.directory.join(hex(&hash))).unwrap();
        assert_eq!(final_meta.mode() & 0o777, 0o444);
        assert_eq!(final_meta.nlink(), 1);
        assert!(publication_paths(&store).is_empty());
        assert_eq!(store.observation().unwrap().file_sync.successes, 1);
        store.publication_trace.as_mut().unwrap().clear();
        let before = store.work();
        assert_eq!(store.write(object).unwrap(), hash);
        assert_eq!(
            store.publication_trace.as_ref().unwrap(),
            &[DirectorySync, DirectorySynced, Acknowledged]
        );
        let after = store.work();
        assert_eq!(after.file_sync_attempts, before.file_sync_attempts);
        assert_eq!(
            after.directory_sync_attempts - before.directory_sync_attempts,
            1
        );
        assert_eq!(after.directory_syncs - before.directory_syncs, 1);
        assert_eq!(after.publication_reuses - before.publication_reuses, 1);
    }
    #[test]
    fn readonly_mode_does_not_revoke_the_existing_owned_writer() {
        let fixture = Fixture::new();
        let path = fixture.0.join("owned-writer");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(b"first").unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o444))
            .unwrap();
        file.write_all(b"second").unwrap();
        file.sync_all().unwrap();
        drop(file);
        assert_eq!(fs::read(path).unwrap(), b"firstsecond");
    }
    #[test]
    fn publication_operation_errors_propagate_without_root_or_success_acknowledgement() {
        use PublicationStage::*;
        for (stage, file_attempts, file_successes, dir_attempts, dir_successes, linked) in [
            (Write, 0, 0, 0, 0, false),
            (Permissions, 0, 0, 0, 0, false),
            (FileSync, 1, 0, 0, 0, false),
            (TemporaryDirectorySync, 1, 1, 1, 0, false),
            (Link, 1, 1, 1, 1, false),
            (Remove, 1, 1, 1, 1, true),
            (DirectorySync, 1, 1, 2, 1, true),
        ] {
            let fixture = Fixture::new();
            let mut store = fixture.store(1, Coverage::Sparse);
            let old = populate(&mut store, 2);
            let (hash, _) = row_object(&store, 2);
            store.enable_observations();
            store.publication_trace = Some(Vec::new());
            store.fault = Some(TestFault::Fail(stage));
            let before = store.work();
            assert!(
                matches!(
                    store.apply(&old, &[put(2)], Budget::default()),
                    Err(Error::Io)
                ),
                "{stage:?}"
            );
            let after = store.work();
            assert_eq!(
                (
                    after.file_sync_attempts - before.file_sync_attempts,
                    after.file_syncs - before.file_syncs
                ),
                (file_attempts, file_successes),
                "{stage:?}"
            );
            assert_eq!(
                (
                    after.directory_sync_attempts - before.directory_sync_attempts,
                    after.directory_syncs - before.directory_syncs
                ),
                (dir_attempts, dir_successes),
                "{stage:?}"
            );
            assert_eq!(
                store.directory.join(hex(&hash)).exists(),
                linked,
                "{stage:?}"
            );
            let trace = store.publication_trace.as_ref().unwrap();
            assert!(!trace.contains(&Acknowledged));
            if matches!(stage, Permissions | FileSync) {
                assert!(!trace.contains(&Link));
            }
            let observation = store.observation().unwrap();
            assert_eq!(observation.publication_write.successes, 0);
            assert_eq!(observation.publication_write.failures, 1);
            assert_eq!(observation.file_sync.calls, file_attempts);
            assert_eq!(observation.file_sync.successes, file_successes);
            assert_eq!(observation.directory_sync.calls, dir_attempts);
            assert_eq!(observation.directory_sync.successes, dir_successes);
            drop(store);
            let mut reopen = fixture.store(1, Coverage::Sparse);
            for n in 0..2 {
                assert_eq!(
                    reopen.get(&old, &key(n)).unwrap(),
                    Some(format!("public-row-{n}").into_bytes())
                );
            }
            assert_eq!(reopen.get(&old, &key(2)).unwrap(), None);
            let next = reopen.apply(&old, &[put(2)], Budget::default()).unwrap();
            assert!(reopen.get(&next, &key(2)).unwrap().is_some());
        }
    }
    #[test]
    fn already_exists_at_link_revalidates_exact_bytes_and_refuses_collision() {
        for corrupt in [false, true] {
            let fixture = Fixture::new();
            let mut store = fixture.store(1, Coverage::Sparse);
            let old = populate(&mut store, 1);
            let (hash, bytes) = row_object(&store, 1);
            store.fault = Some(TestFault::LinkCollision { corrupt });
            let before = store.work();
            let result = store.apply(&old, &[put(1)], Budget::default());
            let path = store.directory.join(hex(&hash));
            if corrupt {
                assert!(matches!(result, Err(Error::Corrupt)));
                assert_eq!(fs::read(&path).unwrap(), b"collision");
                assert_eq!(store.work().directory_syncs - before.directory_syncs, 1);
                assert_eq!(publication_paths(&store).len(), 1);
            } else {
                let next = result.unwrap();
                assert!(store.get(&next, &key(1)).unwrap().is_some());
                assert_eq!(fs::read(&path).unwrap(), bytes);
                assert_eq!(store.work().directory_syncs - before.directory_syncs, 4);
                assert!(publication_paths(&store).is_empty());
            }
            assert_eq!(store.work().objects_published, before.objects_published);
            assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o444);
            assert!(store.get(&old, &key(0)).unwrap().is_some());
            assert!(store.get(&old, &key(1)).unwrap().is_none());
        }
    }
    #[test]
    fn cached_final_page_republication_refuses_bytes_context_symlink_and_writable_mode() {
        for kind in ["bytes", "context", "symlink", "writable"] {
            let fixture = Fixture::new();
            let mut store = fixture.store(1, Coverage::Sparse);
            let root = populate(&mut store, 1);
            let hash = root.index.as_ref().unwrap().hash;
            let object = store.load(hash).unwrap();
            assert!(store.cache.contains_key(&hash));
            let path = store.directory.join(hex(&hash));
            let before = store.work();
            match kind {
                "bytes" => replace_bytes(&path, b"substitution"),
                "context" => {
                    let mut value: Value =
                        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                    value["context"]["network"] = json!(hex(&[99; 32]));
                    replace_bytes(&path, &serde_json::to_vec(&value).unwrap());
                }
                "symlink" => {
                    let target = fixture.0.join("retained-original");
                    fs::rename(&path, &target).unwrap();
                    std::os::unix::fs::symlink(target, &path).unwrap();
                }
                "writable" => {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap()
                }
                _ => unreachable!(),
            }
            let bad_bytes = fs::read(&path).unwrap();
            let bad_meta = fs::symlink_metadata(&path).unwrap();
            assert!(store.write(object).is_err(), "{kind}");
            assert_eq!(store.work().objects_published, before.objects_published);
            assert_eq!(store.work().file_sync_attempts, before.file_sync_attempts);
            assert_eq!(
                store.work().directory_sync_attempts,
                before.directory_sync_attempts
            );
            assert_eq!(fs::read(&path).unwrap(), bad_bytes);
            assert_eq!(fs::symlink_metadata(&path).unwrap().mode(), bad_meta.mode());
            assert!(!store.cache.contains_key(&hash));
        }
    }
    #[test]
    fn alias_removal_does_not_lower_materialized_floor_before_directory_durability() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let state = Default::default();
        store.set_publication_budget(Some(batch_budget(&state)));
        let object = Object::Record {
            key: key(0),
            value: b"public-row-0".to_vec(),
        };
        let (hash, bytes) = row_object(&store, 0);
        store.fault = Some(TestFault::DirectoryError);
        assert_eq!(store.write(object.clone()), Err(Error::Io));
        assert!(publication_paths(&store).is_empty());
        assert_eq!(fs::read(store.directory.join(hex(&hash))).unwrap(), bytes);
        {
            let state = state.lock().unwrap();
            assert_eq!(state.events.last(), Some(&(2 * bytes.len() as i64, 2)));
            assert_eq!(state.completed, 0);
        }
        // Existing canonical bytes still require a successful directory sync;
        // exact retry does not create another alias or refund the old permit.
        assert_eq!(store.write(object.clone()), Err(Error::Io));
        store.fault = None;
        assert_eq!(store.write(object), Ok(hash));
        let state = state.lock().unwrap();
        assert_eq!(state.growth.len(), 1);
        assert_eq!(state.completed, 0);
        assert!(publication_paths(&store).is_empty());
    }
    #[test]
    fn directory_uncertainty_requires_repeated_fsync_even_on_existing_object() {
        let fixture = Fixture::new();
        let mut store = fixture.store(1, Coverage::Sparse);
        let old = populate(&mut store, 1);
        let (hash, bytes) = row_object(&store, 1);
        store.fault = Some(TestFault::DirectoryError);
        assert!(matches!(
            store.apply(&old, &[put(1)], Budget::default()),
            Err(Error::Io)
        ));
        assert_eq!(fs::read(store.directory.join(hex(&hash))).unwrap(), bytes);
        let written = store.work.object_writes;
        // Valid existing canonical bytes cannot bypass continued directory error.
        assert!(matches!(
            store.apply(&old, &[put(1)], Budget::default()),
            Err(Error::Io)
        ));
        assert_eq!(store.work.object_writes, written);
        assert!(store.get(&old, &key(1)).unwrap().is_none());
        store.fault = None;
        let syncs = store.work.syncs;
        let next = store.apply(&old, &[put(1)], Budget::default()).unwrap();
        assert!(store.work.syncs > syncs);
        assert!(store.get(&next, &key(1)).unwrap().is_some());
    }
    #[test]
    fn publication_kill_child() {
        let Some(directory) = std::env::var_os("CEC_PUBLIC_PAGE_KILL_DIRECTORY") else {
            return;
        };
        let directory = PathBuf::from(directory);
        let boundary = std::env::var("CEC_PUBLIC_PAGE_KILL_STAGE").unwrap();
        let mut store = PageStore::open(
            &directory,
            [1; 32],
            context(),
            "committed-public-index",
            Coverage::Sparse,
        )
        .unwrap();
        let old =
            Root::decode(&fs::read(directory.join("selected-public-root.json")).unwrap()).unwrap();
        let stage = match boundary.as_str() {
            "partial" => PublicationStage::PartialWrite,
            "payload" => PublicationStage::PayloadWritten,
            "mode" => PublicationStage::PermissionsSet,
            "file-sync" => PublicationStage::FileSynced,
            "durable" => PublicationStage::TemporaryDurable,
            "published" => PublicationStage::Published,
            "remove" => PublicationStage::Remove,
            "alias-removed" => PublicationStage::AliasRemoved,
            "directory" => PublicationStage::DirectorySync,
            "directory-synced" => PublicationStage::DirectorySynced,
            _ => panic!("fixed fixture stage"),
        };
        store.fault = Some(TestFault::Kill(stage));
        let _ = store.apply(&old, &[put(1)], Budget::default());
        panic!("expected actual SIGKILL before returning");
    }
    #[test]
    fn actual_sigkill_publication_boundaries_allow_reopen_and_exact_retry() {
        use std::os::unix::process::ExitStatusExt;
        for boundary in [
            "partial",
            "payload",
            "mode",
            "file-sync",
            "durable",
            "published",
            "remove",
            "alias-removed",
            "directory",
            "directory-synced",
        ] {
            let fixture = Fixture::new();
            let mut store = fixture.store(1, Coverage::Sparse);
            let old = populate(&mut store, 1);
            fs::write(fixture.0.join("selected-public-root.json"), old.encode()).unwrap();
            let (hash, bytes) = row_object(&store, 1);
            let original_temporaries = publication_paths(&store).len();
            drop(store);
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "page_store::tests::publication_kill_child",
                    "--test-threads=1",
                ])
                .env("CEC_PUBLIC_PAGE_KILL_DIRECTORY", &fixture.0)
                .env("CEC_PUBLIC_PAGE_KILL_STAGE", boundary)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                if std::time::Instant::now() >= deadline {
                    child.kill().unwrap();
                    let _ = child.wait();
                    panic!("fixture child deadline");
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            };
            assert_eq!(status.signal(), Some(9));
            let mut reopen = fixture.store(1, Coverage::Sparse);
            let selected =
                Root::decode(&fs::read(fixture.0.join("selected-public-root.json")).unwrap())
                    .unwrap();
            assert_eq!(selected, old);
            assert!(reopen.get(&selected, &key(0)).unwrap().is_some());
            assert!(reopen.get(&selected, &key(1)).unwrap().is_none());
            if matches!(
                boundary,
                "partial" | "payload" | "mode" | "file-sync" | "durable"
            ) {
                assert!(!reopen.directory.join(hex(&hash)).exists());
            } else {
                assert_eq!(fs::read(reopen.directory.join(hex(&hash))).unwrap(), bytes);
            }
            let evidence = publication_paths(&reopen);
            let alias_removed =
                matches!(boundary, "alias-removed" | "directory" | "directory-synced");
            assert_eq!(
                evidence.len(),
                original_temporaries + usize::from(!alias_removed)
            );
            let next = reopen
                .apply(&selected, &[put(1)], Budget::default())
                .unwrap();
            assert!(reopen.get(&next, &key(1)).unwrap().is_some());
            assert!(evidence.iter().all(|path| path.exists()));
        }
    }
}

#[cfg(test)]
#[path = "page_store_range_tests.rs"]
mod range_tests;
