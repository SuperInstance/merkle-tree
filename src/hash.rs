//! Hash functions for the tree.
//!
//! Leaves are hashed with the prefix byte `0x00` and inner nodes with `0x01`,
//! so one can never be taken for the other.

use sha2::{Digest, Sha256};

/// A 32-byte hash.
pub type Hash = [u8; 32];

/// A 32-byte hash function. [`HashStrategy::hash`] must resist collisions.
pub trait HashStrategy: Clone + Default + Send + Sync {
    /// Hash the parts, one after another.
    fn hash(parts: &[&[u8]]) -> Hash;

    /// The hash of a leaf.
    fn leaf(data: &[u8]) -> Hash {
        Self::hash(&[&[0], data])
    }

    /// The hash of an inner node.
    fn node(left: &Hash, right: &Hash) -> Hash {
        Self::hash(&[&[1], left, right])
    }
}

/// SHA-256.
#[derive(Debug, Clone, Default)]
pub struct Sha256Hasher;

impl HashStrategy for Sha256Hasher {
    fn hash(parts: &[&[u8]]) -> Hash {
        let mut hasher = Sha256::new();
        parts.iter().for_each(|p| hasher.update(p));
        hasher.finalize().into()
    }
}

/// BLAKE3.
#[derive(Debug, Clone, Default)]
pub struct Blake3Hasher;

impl HashStrategy for Blake3Hasher {
    fn hash(parts: &[&[u8]]) -> Hash {
        let mut hasher = blake3::Hasher::new();
        parts.iter().for_each(|p| {
            hasher.update(p);
        });
        *hasher.finalize().as_bytes()
    }
}
