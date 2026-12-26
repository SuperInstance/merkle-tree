//! Consistency proofs (RFC 9162, section 2.1.4): a newer tree starts with all
//! the leaves of an older one.

use crate::hash::{HashStrategy, Sha256Hasher};
use crate::tree::MerkleTree;
use crate::Hash;

/// Proof that one tree extends another.
#[derive(Debug, Clone)]
pub struct ConsistencyProof<H: HashStrategy = Sha256Hasher> {
    /// The node hashes of the proof.
    pub hashes: Vec<Hash>,
    _marker: std::marker::PhantomData<H>,
}

/// Root of the subtree over the leaf hashes; `leaves` is not empty.
fn subtree<H: HashStrategy>(leaves: &[Hash]) -> Hash {
    if leaves.len() == 1 {
        return leaves[0];
    }
    let k = leaves.len().next_power_of_two() / 2;
    H::node(&subtree::<H>(&leaves[..k]), &subtree::<H>(&leaves[k..]))
}

fn subproof<H: HashStrategy>(m: usize, leaves: &[Hash], whole: bool, out: &mut Vec<Hash>) {
    if m == leaves.len() {
        if !whole {
            out.push(subtree::<H>(leaves));
        }
        return;
    }
    let k = leaves.len().next_power_of_two() / 2;
    if m <= k {
        subproof::<H>(m, &leaves[..k], whole, out);
        out.push(subtree::<H>(&leaves[k..]));
    } else {
        subproof::<H>(m - k, &leaves[k..], false, out);
        out.push(subtree::<H>(&leaves[..k]));
    }
}

impl<H: HashStrategy> ConsistencyProof<H> {
    /// A proof that the first `old_size` leaves of `tree` are an older tree.
    /// `None` unless `1 <= old_size <= tree.leaf_count()`.
    pub fn generate(tree: &MerkleTree<H>, old_size: usize) -> Option<Self> {
        if old_size == 0 || old_size > tree.leaf_count() {
            return None;
        }
        let mut hashes = Vec::new();
        subproof::<H>(old_size, tree.leaf_hashes(), true, &mut hashes);
        Some(Self::from_hashes(hashes))
    }

    /// Rebuild a proof that was sent or stored.
    pub fn from_hashes(hashes: Vec<Hash>) -> Self {
        Self {
            hashes,
            _marker: std::marker::PhantomData,
        }
    }

    /// Whether the tree `(new_root, new_size)` extends `(old_root, old_size)`.
    /// Take the roots and sizes from a source you trust.
    pub fn verify(
        &self,
        old_root: &Hash,
        old_size: usize,
        new_root: &Hash,
        new_size: usize,
    ) -> bool {
        if old_size == 0 || old_size > new_size {
            return false;
        }
        if old_size == new_size {
            return self.hashes.is_empty() && old_root == new_root;
        }
        let mut path = self.hashes.iter();
        // An old tree that is a full subtree is not repeated in the proof.
        let first = if old_size.is_power_of_two() {
            *old_root
        } else {
            match path.next() {
                Some(h) => *h,
                None => return false,
            }
        };
        let (mut node, mut last) = (old_size - 1, new_size - 1);
        while node & 1 == 1 {
            node >>= 1;
            last >>= 1;
        }
        let (mut old, mut new) = (first, first);
        for c in path {
            if last == 0 {
                return false;
            }
            if node & 1 == 1 || node == last {
                old = H::node(c, &old);
                new = H::node(c, &new);
                while node & 1 == 0 && node != 0 {
                    node >>= 1;
                    last >>= 1;
                }
            } else {
                new = H::node(&new, c);
            }
            node >>= 1;
            last >>= 1;
        }
        last == 0 && old == *old_root && new == *new_root
    }
}
