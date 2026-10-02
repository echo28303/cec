use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

/// Cumulative structural work for this tree and the history of its snapshots.
/// `node_copies` counts allocated nodes (including new leaves); cloning a snapshot
/// allocates no nodes. Root access hashes and visits no nodes. Witness accounting
/// records only successful queries, with one relaxed atomic update per query.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeWorkSnapshot {
    pub hash_calls: u64,
    pub node_copies: u64,
    pub witness_nodes: u64,
    /// Calls to the pinned same-level batch API; singleton pairs use scalar hash.
    pub batch_calls: u64,
    pub batch_pairs: u64,
    pub batch_max_width: u64,
}

// Bounds the upstream projective-point and output vectors independently of
// checkpoint size or initial-history loading. This changes no consensus limit.
const MAX_BATCH_PAIRS: usize = 256;

struct Node {
    hash: MerkleHashOrchard,
    left: Option<Arc<Node>>,
    right: Option<Arc<Node>>,
}

struct PendingNode {
    left: Option<Arc<Node>>,
    right: Option<Arc<Node>>,
    left_hash: MerkleHashOrchard,
    right_hash: MerkleHashOrchard,
}

impl PendingNode {
    fn new(left: Option<Arc<Node>>, right: Option<Arc<Node>>, height: u8) -> Self {
        Self {
            left_hash: subtree_hash(left.as_ref(), height),
            right_hash: subtree_hash(right.as_ref(), height),
            left,
            right,
        }
    }

    fn finish(self, hash: MerkleHashOrchard) -> Arc<Node> {
        Arc::new(Node {
            hash,
            left: self.left,
            right: self.right,
        })
    }
}

/// Fixed-depth immutable Orchard tree. Empty subtrees are implicit; populated
/// nodes cache their hashes and share untouched descendants with old snapshots.
pub struct CommitmentTree {
    root: Option<Arc<Node>>,
    len: u64,
    hash_calls: u64,
    node_copies: u64,
    witness_nodes: AtomicU64,
    batch_calls: u64,
    batch_pairs: u64,
    batch_max_width: u64,
    // Component ablation only: retain identical representation and pair schedule.
    #[cfg(test)]
    scalar_hashing: bool,
}

impl Default for CommitmentTree {
    fn default() -> Self {
        Self {
            root: None,
            len: 0,
            hash_calls: 0,
            node_copies: 0,
            witness_nodes: AtomicU64::new(0),
            batch_calls: 0,
            batch_pairs: 0,
            batch_max_width: 0,
            #[cfg(test)]
            scalar_hashing: false,
        }
    }
}

impl Clone for CommitmentTree {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            len: self.len,
            hash_calls: self.hash_calls,
            node_copies: self.node_copies,
            witness_nodes: AtomicU64::new(self.witness_nodes.load(Ordering::Relaxed)),
            batch_calls: self.batch_calls,
            batch_pairs: self.batch_pairs,
            batch_max_width: self.batch_max_width,
            #[cfg(test)]
            scalar_hashing: self.scalar_hashing,
        }
    }
}

fn appended_len(len: u64, count: u64) -> Result<u64> {
    len.checked_add(count)
        .filter(|next| *next <= TREE_CAPACITY)
        .ok_or(CryptoError::TreeFull)
}

fn subtree_hash(node: Option<&Arc<Node>>, height: u8) -> MerkleHashOrchard {
    node.map(|node| node.hash)
        .unwrap_or_else(|| MerkleHashOrchard::empty_root(Level::from(height)))
}

impl CommitmentTree {
    pub fn from_commitments(commitments: &[[u8; 32]]) -> Result<Self> {
        let mut tree = Self::default();
        tree.append(commitments)?;
        Ok(tree)
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn work(&self) -> TreeWorkSnapshot {
        TreeWorkSnapshot {
            hash_calls: self.hash_calls,
            node_copies: self.node_copies,
            witness_nodes: self.witness_nodes.load(Ordering::Relaxed),
            batch_calls: self.batch_calls,
            batch_pairs: self.batch_pairs,
            batch_max_width: self.batch_max_width,
        }
    }

    pub fn append(&mut self, commitments: &[[u8; 32]]) -> Result<()> {
        let count = u64::try_from(commitments.len()).map_err(|_| CryptoError::TreeFull)?;
        let next_len = appended_len(self.len, count)?;
        // Validate the complete batch before allocating replacement tree nodes.
        // A malformed middle commitment changes neither state nor work counters.
        let leaves = commitments
            .iter()
            .map(|bytes| {
                Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(bytes))
                    .map(|commitment| MerkleHashOrchard::from_cmx(&commitment))
                    .ok_or(CryptoError::Malformed("tree commitment"))
            })
            .collect::<Result<Vec<_>>>()?;
        if leaves.is_empty() {
            return Ok(());
        }
        let mut work = TreeWorkSnapshot::default();
        let root = self.append_levels(leaves, &mut work);
        self.root = Some(root);
        self.len = next_len;
        self.hash_calls = self.hash_calls.saturating_add(work.hash_calls);
        self.node_copies = self.node_copies.saturating_add(work.node_copies);
        self.batch_calls = self.batch_calls.saturating_add(work.batch_calls);
        self.batch_pairs = self.batch_pairs.saturating_add(work.batch_pairs);
        self.batch_max_width = self.batch_max_width.max(work.batch_max_width);
        Ok(())
    }

    /// Locate the immutable left siblings at the append boundary in one fixed-
    /// depth traversal. Because committed leaves form a prefix, untouched right
    /// siblings of the new suffix are always empty. No historical scan is needed.
    fn append_boundary(&self) -> [Option<Arc<Node>>; 32] {
        let mut boundary = std::array::from_fn(|_| None);
        let mut node = self.root.as_ref();
        for height in (0..TREE_DEPTH).rev() {
            if let Some(current) = node {
                if self.len & (1_u64 << height) != 0 {
                    boundary[height as usize] = current.left.clone();
                    node = current.right.as_ref();
                } else {
                    node = current.left.as_ref();
                }
            }
        }
        boundary
    }

    /// Build the contiguous affected suffix bottom-up. At each level only new
    /// nodes and at most one stored left-boundary sibling contribute. Batch hash
    /// temporaries are bounded; all upper single-parent levels use scalar combine
    /// and reuse the current Vec allocation. Old subtrees are never traversed or
    /// copied into these working vectors.
    fn append_levels(
        &self,
        leaves: Vec<MerkleHashOrchard>,
        work: &mut TreeWorkSnapshot,
    ) -> Arc<Node> {
        let mut boundary = self.append_boundary();
        work.node_copies = leaves.len() as u64;
        let mut nodes: Vec<_> = leaves
            .into_iter()
            .map(|hash| {
                Arc::new(Node {
                    hash,
                    left: None,
                    right: None,
                })
            })
            .collect();
        let mut position = self.len;
        for height in 0..TREE_DEPTH {
            let parent_count = ((position & 1) + nodes.len() as u64 + 1) / 2;
            if parent_count == 1 {
                let right = if position & 1 != 0 || nodes.len() == 2 {
                    nodes.pop()
                } else {
                    None
                };
                let left = if position & 1 != 0 {
                    boundary[height as usize].take()
                } else {
                    nodes.pop()
                };
                let pending = PendingNode::new(left, right, height);
                let hash = MerkleHashOrchard::combine(
                    Level::from(height),
                    &pending.left_hash,
                    &pending.right_hash,
                );
                work.hash_calls += 1;
                work.node_copies += 1;
                nodes.push(pending.finish(hash));
            } else {
                let mut parents = Vec::with_capacity(parent_count as usize);
                let mut pending = Vec::with_capacity((parent_count as usize).min(MAX_BATCH_PAIRS));
                let mut children = nodes.into_iter();
                if position & 1 != 0 {
                    pending.push(PendingNode::new(
                        boundary[height as usize].take(),
                        children.next(),
                        height,
                    ));
                }
                while let Some(left) = children.next() {
                    pending.push(PendingNode::new(Some(left), children.next(), height));
                    if pending.len() == MAX_BATCH_PAIRS {
                        self.finish_batch(height, &mut pending, &mut parents, work);
                    }
                }
                if !pending.is_empty() {
                    self.finish_batch(height, &mut pending, &mut parents, work);
                }
                debug_assert_eq!(parents.len(), parent_count as usize);
                nodes = parents;
            }
            position >>= 1;
        }
        debug_assert_eq!(nodes.len(), 1);
        nodes
            .pop()
            .expect("a nonempty validated append produces one root")
    }

    fn finish_batch(
        &self,
        height: u8,
        pending: &mut Vec<PendingNode>,
        parents: &mut Vec<Arc<Node>>,
        work: &mut TreeWorkSnapshot,
    ) {
        let width = pending.len() as u64;
        work.hash_calls += width;
        work.node_copies += width;
        #[cfg(test)]
        if self.scalar_hashing && width > 1 {
            parents.extend(pending.drain(..).map(|node| {
                let hash = MerkleHashOrchard::combine(
                    Level::from(height),
                    &node.left_hash,
                    &node.right_hash,
                );
                node.finish(hash)
            }));
            return;
        }
        if width == 1 {
            let node = pending.pop().expect("singleton parent batch");
            let hash =
                MerkleHashOrchard::combine(Level::from(height), &node.left_hash, &node.right_hash);
            parents.push(node.finish(hash));
        } else {
            debug_assert!(pending.len() <= MAX_BATCH_PAIRS);
            let hashes = MerkleHashOrchard::combine_batch(
                Level::from(height),
                pending
                    .iter()
                    .map(|node| (&node.left_hash, &node.right_hash)),
            );
            debug_assert_eq!(hashes.len(), pending.len());
            work.batch_calls += 1;
            work.batch_pairs += width;
            work.batch_max_width = work.batch_max_width.max(width);
            parents.extend(
                pending
                    .drain(..)
                    .zip(hashes)
                    .map(|(node, hash)| node.finish(hash)),
            );
        }
    }

    pub fn root(&self) -> Anchor {
        subtree_hash(self.root.as_ref(), TREE_DEPTH).into()
    }

    pub fn witness(&self, position: u64) -> Result<MerklePath> {
        if position >= self.len {
            return Err(CryptoError::Witness);
        }
        let encoded_position = u32::try_from(position).map_err(|_| CryptoError::Witness)?;
        let mut path = [MerkleHashOrchard::empty_leaf(); 32];
        let mut node = self.root.as_ref();
        for child_height in (0..TREE_DEPTH).rev() {
            let current = node.ok_or(CryptoError::Witness)?;
            let (next, sibling) = if position & (1_u64 << child_height) == 0 {
                (current.left.as_ref(), current.right.as_ref())
            } else {
                (current.right.as_ref(), current.left.as_ref())
            };
            path[child_height as usize] = subtree_hash(sibling, child_height);
            node = next;
        }
        if node.is_none() {
            return Err(CryptoError::Witness);
        }
        let _ = self
            .witness_nodes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(u64::from(TREE_DEPTH)))
            });
        Ok(MerklePath::from_parts(encoded_position, path))
    }
}

#[cfg(test)]
#[path = "tree_tests.rs"]
mod tests;
