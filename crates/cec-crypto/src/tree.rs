use super::*;
use crate::nam_tree;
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
}

struct Node {
    hash: MerkleHashOrchard,
    left: Option<Arc<Node>>,
    right: Option<Arc<Node>>,
}

/// Fixed-depth immutable current NAM tree. Empty subtrees are implicit; populated
/// nodes cache their hashes and share untouched descendants with old snapshots.
/// Orchard types carry canonical field bytes only; all hashing is NAM hashing.
pub struct CommitmentTree {
    root: Option<Arc<Node>>,
    len: u64,
    hash_calls: u64,
    node_copies: u64,
    witness_nodes: AtomicU64,
}

impl Default for CommitmentTree {
    fn default() -> Self {
        Self {
            root: None,
            len: 0,
            hash_calls: 0,
            node_copies: 0,
            witness_nodes: AtomicU64::new(0),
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
        .unwrap_or_else(|| nam_tree::empty_root(height))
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
        }
    }

    pub fn append(&mut self, commitments: &[[u8; 32]]) -> Result<()> {
        let count = u64::try_from(commitments.len()).map_err(|_| CryptoError::TreeFull)?;
        let next_len = appended_len(self.len, count)?;
        // Validate the complete batch before allocating replacement tree nodes.
        // A malformed middle commitment changes neither state nor work counters.
        let leaves = commitments
            .iter()
            .map(|bytes| nam_tree::leaf(bytes).ok_or(CryptoError::Malformed("tree commitment")))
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

    /// Build only the affected suffix bottom-up, reusing the immutable left
    /// boundary. Every parent uses the current NAM relation at its exact level.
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
            let mut parents = Vec::with_capacity(parent_count as usize);
            let mut children = nodes.into_iter();
            let mut left = if position & 1 != 0 {
                boundary[height as usize].take()
            } else {
                children.next()
            };
            while let Some(left_node) = left {
                let right = children.next();
                let hash = nam_tree::combine(
                    height,
                    &left_node.hash,
                    &subtree_hash(right.as_ref(), height),
                );
                parents.push(Arc::new(Node {
                    hash,
                    left: Some(left_node),
                    right,
                }));
                work.hash_calls += 1;
                work.node_copies += 1;
                left = children.next();
            }
            debug_assert_eq!(parents.len(), parent_count as usize);
            nodes = parents;
            position >>= 1;
        }
        debug_assert_eq!(nodes.len(), 1);
        nodes
            .pop()
            .expect("a nonempty validated append produces one root")
    }

    pub fn root(&self) -> Anchor {
        subtree_hash(self.root.as_ref(), TREE_DEPTH).into()
    }

    /// Current NAM proof witness. Inclusion authority remains with the caller's
    /// authenticated ledger root and position.
    pub fn nam_witness(&self, position: u64) -> Result<cec_nam::proof::Membership> {
        self.witness(position)
            .map(|path| nam_tree::membership(&path))
    }

    /// Canonical path bytes for existing consumers. Use `nam_witness` for the
    /// current relation; Orchard's `MerklePath::root` uses a different hash.
    pub fn witness(&self, position: u64) -> Result<MerklePath> {
        if position >= self.len {
            return Err(CryptoError::Witness);
        }
        let encoded_position = u32::try_from(position).map_err(|_| CryptoError::Witness)?;
        let mut path = [nam_tree::empty_root(0); 32];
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
