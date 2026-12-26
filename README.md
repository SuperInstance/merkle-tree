# merkle-tree

A Merkle tree library for Rust: the tree of RFC 6962, with inclusion, batch and
consistency proofs.

**Written for learning. Not audited. Do not protect real secrets with it.**

## Features

- **RFC 6962 tree hash** — leaf and node prefixes, no padding
- **Pluggable hash strategies** — SHA-256 and BLAKE3 built in
- **Membership proofs** — checked against a root and size you supply
- **Batch proofs** — verify multiple leaves at once
- **Consistency proofs** — a newer tree extends an older one

Quad trees are no longer supported.

## Install

```sh
cargo add si-merkle-tree
```

## Usage

```rust
use si_merkle_tree::{ConsistencyProof, MerkleProof, MerkleTree};

let tree: MerkleTree = MerkleTree::new(&["hello", "world", "foo", "bar"]);
let (root, size) = (tree.root(), tree.leaf_count());

let proof = MerkleProof::generate(&tree, 0).unwrap();
assert!(proof.verify(&root, size, b"hello"));

let older: MerkleTree = MerkleTree::new(&["hello", "world", "foo"]);
let grown = ConsistencyProof::generate(&tree, 3).unwrap();
assert!(grown.verify(&older.root(), 3, &root, size));
```

## Version history

See [CHANGELOG.md](CHANGELOG.md). Releases: see crates.io.

## License

MIT
