use sha2::{Digest, Sha256};
use si_merkle_tree::*;

/// The definition of the tree hash, written out directly.
fn mth(leaves: &[Vec<u8>]) -> Hash {
    let h = |x: Vec<u8>| -> Hash { Sha256::digest(x).into() };
    match leaves.len() {
        0 => h(vec![]),
        1 => h([&[0u8], &leaves[0][..]].concat()),
        n => {
            let mut k = 1;
            while k * 2 < n {
                k *= 2;
            }
            h([&[1u8][..], &mth(&leaves[..k]), &mth(&leaves[k..])].concat())
        }
    }
}

fn leaves(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| format!("leaf {i}").into_bytes()).collect()
}

#[test]
fn every_inclusion_proof() {
    for n in 0..=33 {
        let data = leaves(n);
        let tree: MerkleTree = MerkleTree::new(&data);
        let root = tree.root();
        assert_eq!(root, mth(&data), "n={n}");
        assert!(MerkleProof::generate(&tree, n).is_none());
        for (i, leaf) in data.iter().enumerate() {
            let p = MerkleProof::generate(&tree, i).unwrap();
            assert!(p.verify(&root, n, leaf), "n={n} i={i}");
            assert!(!p.verify(&root, n, b"other"));
            assert!(!p.verify(&[0; 32], n, leaf));
            for j in (0..n).filter(|&j| j != i) {
                let moved = MerkleProof::<Sha256Hasher>::from_parts(j, p.siblings.clone());
                assert!(!moved.verify(&root, n, leaf), "n={n} {i}->{j}");
            }
            let mut long = p.clone();
            long.siblings.push([0; 32]);
            assert!(!long.verify(&root, n, leaf));
        }
    }
}

#[test]
fn every_consistency_proof() {
    for n in 1..=33 {
        let data = leaves(n);
        let tree: MerkleTree = MerkleTree::new(&data);
        for m in 1..=n {
            let p = ConsistencyProof::generate(&tree, m).unwrap();
            let old = mth(&data[..m]);
            assert!(p.verify(&old, m, &tree.root(), n), "m={m} n={n}");
            assert!(!p.verify(&[0; 32], m, &tree.root(), n));
            assert!(!p.verify(&old, m, &[0; 32], n));
            let mut forked = data.clone();
            forked[m - 1] = b"rewritten".to_vec();
            assert!(!p.verify(&mth(&forked[..m]), m, &tree.root(), n));
        }
        assert!(ConsistencyProof::generate(&tree, 0).is_none());
        assert!(ConsistencyProof::generate(&tree, n + 1).is_none());
    }
}

#[test]
fn batches_and_collisions() {
    let data = leaves(5);
    let tree: MerkleTree<Blake3Hasher> = MerkleTree::new(&data);
    let batch = BatchProof::generate(&tree, &[4, 1]).unwrap();
    assert!(batch.verify(&tree.root(), 5, &[&data[4], &data[1]]));
    assert!(!batch.verify(&tree.root(), 5, &[&data[1], &data[4]]));
    let none = BatchProof::generate(&tree, &[]).unwrap();
    assert!(!none.verify::<&[u8]>(&tree.root(), 5, &[]));
    let one: MerkleTree = MerkleTree::new(&[b"a"]);
    let two: MerkleTree = MerkleTree::new(&[&b"a"[..], b""]);
    assert_ne!(one.root(), two.root());
}
