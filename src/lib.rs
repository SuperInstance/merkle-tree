//! # si-merkle-tree
//!
//! The Merkle tree of RFC 6962 (Certificate Transparency): inclusion and
//! consistency proofs. The verifier supplies the root and the tree size; a
//! proof is never trusted to name them.
//!
//! Written for learning. It has not been audited. Do not protect real secrets
//! with it.

pub mod batch;
pub mod consistency;
pub mod hash;
pub mod proof;
pub mod tree;

pub use batch::BatchProof;
pub use consistency::ConsistencyProof;
pub use hash::{Blake3Hasher, Hash, HashStrategy, Sha256Hasher};
pub use proof::MerkleProof;
pub use tree::MerkleTree;

/// Runs the README examples as tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
