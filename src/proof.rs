//! Inclusion proofs (RFC 9162, section 2.1.3).

use crate::hash::{HashStrategy, Sha256Hasher};
use crate::tree::MerkleTree;
use crate::Hash;

/// Proof that one leaf is in a tree.
#[derive(Debug, Clone)]
pub struct MerkleProof<H: HashStrategy = Sha256Hasher> {
    /// Position of the leaf.
    pub leaf_index: usize,
    /// Sibling hashes, from the leaf upwards.
    pub siblings: Vec<Hash>,
    _marker: std::marker::PhantomData<H>,
}

impl<H: HashStrategy> MerkleProof<H> {
    /// A proof for `leaf_index`, or `None` if there is no such leaf.
    pub fn generate(tree: &MerkleTree<H>, leaf_index: usize) -> Option<Self> {
        if leaf_index >= tree.leaf_count() {
            return None;
        }
        let mut pos = leaf_index;
        let mut siblings = Vec::new();
        for level in tree.levels() {
            siblings.extend(level.get(pos ^ 1).filter(|_| level.len() > 1));
            pos /= 2;
        }
        Some(Self::from_parts(leaf_index, siblings))
    }

    /// Rebuild a proof that was sent or stored.
    pub fn from_parts(leaf_index: usize, siblings: Vec<Hash>) -> Self {
        Self {
            leaf_index,
            siblings,
            _marker: std::marker::PhantomData,
        }
    }

    /// Whether `data` is the leaf at [`Self::leaf_index`] of the tree with
    /// this `root` and `tree_size`. Take both from a source you trust.
    pub fn verify(&self, root: &Hash, tree_size: usize, data: &[u8]) -> bool {
        if self.leaf_index >= tree_size {
            return false;
        }
        let (mut node, mut last) = (self.leaf_index, tree_size - 1);
        let mut hash = H::leaf(data);
        for sibling in &self.siblings {
            if last == 0 {
                return false;
            }
            if node & 1 == 1 || node == last {
                hash = H::node(sibling, &hash);
                // Skip the levels where this node had no partner.
                while node & 1 == 0 && node != 0 {
                    node >>= 1;
                    last >>= 1;
                }
            } else {
                hash = H::node(&hash, sibling);
            }
            node >>= 1;
            last >>= 1;
        }
        last == 0 && hash == *root
    }
}
