use sha2::{Digest, Sha256};

pub const EMPTY_ROOT: [u8; 32] = [0u8; 32];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute Merkle root from leaf hashes. Leaves are sorted for deterministic ordering.
pub fn merkle_root(leaves: &mut Vec<[u8; 32]>) -> [u8; 32] {
    if leaves.is_empty() {
        return EMPTY_ROOT;
    }
    leaves.sort();

    let mut current = leaves.clone();
    while current.len() > 1 {
        let mut next = Vec::new();
        for chunk in current.chunks(2) {
            if chunk.len() == 2 {
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(&chunk[0]);
                buf[32..].copy_from_slice(&chunk[1]);
                next.push(sha256(&buf));
            } else {
                next.push(chunk[0]);
            }
        }
        current = next;
    }
    current[0]
}

// --- Ordered Merkle tree with inclusion proofs (for DA sampling) ---

const ZERO_HASH: [u8; 32] = [0u8; 32];

/// An ordered Merkle tree that preserves leaf positions (no sorting).
/// Padded to next power of 2 with zero hashes.
pub struct MerkleTree {
    /// All levels, bottom-up. levels[0] = leaves (padded), levels[last] = [root].
    levels: Vec<Vec<[u8; 32]>>,
    leaf_count: usize,
}

/// Inclusion proof: sibling hashes from leaf to root.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub siblings: Vec<[u8; 32]>,
}

impl MerkleTree {
    /// Build from an ordered slice of leaf hashes. Pads to next power of 2.
    pub fn build(leaves: &[[u8; 32]]) -> Self {
        let leaf_count = leaves.len();
        let padded_len = leaf_count.next_power_of_two().max(2);
        let mut level: Vec<[u8; 32]> = leaves.to_vec();
        level.resize(padded_len, ZERO_HASH);

        let mut levels = vec![level.clone()];

        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.chunks(2) {
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(&pair[0]);
                buf[32..].copy_from_slice(&pair[1]);
                next.push(sha256(&buf));
            }
            levels.push(next.clone());
            level = next;
        }

        MerkleTree { levels, leaf_count }
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }

    /// Generate an inclusion proof for the leaf at `index`.
    pub fn proof(&self, index: usize) -> MerkleProof {
        assert!(index < self.leaf_count, "index out of range");
        let mut siblings = Vec::new();
        let mut idx = index;

        for level in &self.levels[..self.levels.len() - 1] {
            let sibling_idx = idx ^ 1;
            siblings.push(level[sibling_idx]);
            idx /= 2;
        }

        MerkleProof {
            leaf_index: index,
            siblings,
        }
    }
}

impl MerkleProof {
    /// Verify this proof against a known leaf hash and root.
    pub fn verify(&self, leaf_hash: &[u8; 32], root: &[u8; 32]) -> bool {
        let mut hash = *leaf_hash;
        let mut idx = self.leaf_index;

        for sibling in &self.siblings {
            let mut buf = [0u8; 64];
            if idx % 2 == 0 {
                buf[..32].copy_from_slice(&hash);
                buf[32..].copy_from_slice(sibling);
            } else {
                buf[..32].copy_from_slice(sibling);
                buf[32..].copy_from_slice(&hash);
            }
            hash = sha256(&buf);
            idx /= 2;
        }

        hash == *root
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_root() {
        assert_eq!(merkle_root(&mut vec![]), EMPTY_ROOT);
    }

    #[test]
    fn single_leaf() {
        let h = sha256(b"hello");
        assert_eq!(merkle_root(&mut vec![h]), h);
    }

    #[test]
    fn order_independent() {
        let a = sha256(b"hello");
        let b = sha256(b"world");
        assert_eq!(
            merkle_root(&mut vec![a, b]),
            merkle_root(&mut vec![b, a]),
        );
    }

    #[test]
    fn merkle_tree_proof_verify() {
        let leaves: Vec<[u8; 32]> = (0..8u8).map(|i| sha256(&[i])).collect();
        let tree = MerkleTree::build(&leaves);
        let root = tree.root();

        // Every leaf should produce a valid proof
        for (i, leaf) in leaves.iter().enumerate() {
            let proof = tree.proof(i);
            assert!(proof.verify(leaf, &root), "proof failed for leaf {i}");
        }
    }

    #[test]
    fn merkle_tree_tamper_detection() {
        let leaves: Vec<[u8; 32]> = (0..4u8).map(|i| sha256(&[i])).collect();
        let tree = MerkleTree::build(&leaves);
        let root = tree.root();
        let proof = tree.proof(0);

        // Tampered leaf should fail verification
        let fake_leaf = sha256(b"tampered");
        assert!(!proof.verify(&fake_leaf, &root));
    }

    #[test]
    fn merkle_tree_non_power_of_two() {
        // 5 leaves — padded to 8
        let leaves: Vec<[u8; 32]> = (0..5u8).map(|i| sha256(&[i])).collect();
        let tree = MerkleTree::build(&leaves);
        let root = tree.root();

        for (i, leaf) in leaves.iter().enumerate() {
            let proof = tree.proof(i);
            assert!(proof.verify(leaf, &root), "proof failed for leaf {i}");
        }
    }
}
