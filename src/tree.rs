//! Tree construction.

use crate::hash::{HashStrategy, Sha256Hasher};
use crate::Hash;

/// A Merkle tree over a list of byte strings.
///
/// An unpaired node moves up a level unchanged; nothing is padded or
/// duplicated. This gives the tree hash of RFC 6962.
#[derive(Debug, Clone)]
pub struct MerkleTree<H: HashStrategy = Sha256Hasher> {
    /// Leaf hashes first, the root level last. Never empty.
    levels: Vec<Vec<Hash>>,
    _marker: std::marker::PhantomData<H>,
}

impl<H: HashStrategy> MerkleTree<H> {
    /// Build a tree. Any number of leaves, including none.
    pub fn new<L: AsRef<[u8]>>(leaves: &[L]) -> Self {
        let mut levels = vec![leaves
            .iter()
            .map(|l| H::leaf(l.as_ref()))
            .collect::<Vec<_>>()];
        while levels[levels.len() - 1].len() > 1 {
            let next = levels[levels.len() - 1]
                .chunks(2)
                .map(|pair| match pair {
                    [a, b] => H::node(a, b),
                    _ => pair[0],
                })
                .collect();
            levels.push(next);
        }
        Self {
            levels,
            _marker: std::marker::PhantomData,
        }
    }

    /// The root. For an empty tree, the hash of the empty string.
    pub fn root(&self) -> Hash {
        let top = &self.levels[self.levels.len() - 1];
        top.first().copied().unwrap_or_else(|| H::hash(&[]))
    }

    /// Number of leaves.
    pub fn leaf_count(&self) -> usize {
        self.levels[0].len()
    }

    /// Hash of the leaf at `index`.
    pub fn leaf_hash(&self, index: usize) -> Option<Hash> {
        self.levels[0].get(index).copied()
    }

    /// All leaf hashes.
    pub fn leaf_hashes(&self) -> &[Hash] {
        &self.levels[0]
    }

    pub(crate) fn levels(&self) -> &[Vec<Hash>] {
        &self.levels
    }
}
