//! Several inclusion proofs at once.

use crate::hash::{HashStrategy, Sha256Hasher};
use crate::proof::MerkleProof;
use crate::tree::MerkleTree;
use crate::Hash;

/// One inclusion proof per requested leaf.
#[derive(Debug, Clone)]
pub struct BatchProof<H: HashStrategy = Sha256Hasher> {
    /// The proofs, in the order requested.
    pub proofs: Vec<MerkleProof<H>>,
}

impl<H: HashStrategy> BatchProof<H> {
    /// Proofs for the indices, or `None` if any is out of range.
    pub fn generate(tree: &MerkleTree<H>, indices: &[usize]) -> Option<Self> {
        let proofs = indices
            .iter()
            .map(|&i| MerkleProof::generate(tree, i))
            .collect::<Option<Vec<_>>>()?;
        Some(Self { proofs })
    }

    /// Whether every `data[i]` matches `proofs[i]`. An empty batch proves
    /// nothing and gives `false`.
    pub fn verify<L: AsRef<[u8]>>(&self, root: &Hash, tree_size: usize, data: &[L]) -> bool {
        !self.proofs.is_empty()
            && data.len() == self.proofs.len()
            && self
                .proofs
                .iter()
                .zip(data)
                .all(|(p, d)| p.verify(root, tree_size, d.as_ref()))
    }

    /// Number of proofs.
    pub fn len(&self) -> usize {
        self.proofs.len()
    }

    /// Whether there are no proofs.
    pub fn is_empty(&self) -> bool {
        self.proofs.is_empty()
    }
}
