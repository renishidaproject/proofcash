use proofcash_crypto::goldilocks_hash;
use serde::{Deserialize, Serialize};

/// An append-only Merkle Mountain Range accumulator
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MerkleMountainRange {
    /// Flattened array of all node hashes in the MMR
    pub nodes: Vec<[u8; 32]>,
    /// Total number of leaves inserted
    pub leaf_count: usize,
}

impl MerkleMountainRange {
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            leaf_count: 0,
        }
    }

    /// Appends a new commitment leaf to the MMR and collapses complete subtrees
    pub fn append(&mut self, leaf_commitment: [u8; 32]) -> usize {
        let leaf_idx = self.nodes.len();
        let leaf_pos = self.leaf_count; // 0-based leaf ordinal before increment
        self.nodes.push(leaf_commitment);
        self.leaf_count += 1;

        // Canonical MMR peak collapsing: merge exactly leaf_pos.trailing_ones() complete subtrees
        let merges = leaf_pos.trailing_ones() as usize;
        let mut current_idx = leaf_idx;

        for height in 0..merges {
            let left_subtree_size = (1usize << (height + 1)) - 1;
            let left_idx = current_idx - left_subtree_size;
            let parent_hash = goldilocks_hash(&self.nodes[left_idx], &self.nodes[current_idx]);
            self.nodes.push(parent_hash);
            current_idx = self.nodes.len() - 1;
        }

        leaf_idx
    }

    /// Calculates the bag of peaks representing the state root
    pub fn get_peaks(&self) -> Vec<[u8; 32]> {
        if self.nodes.is_empty() {
            return Vec::new();
        }
        let mut peaks = Vec::new();
        let mut n = self.leaf_count;
        let mut cursor = 0;

        while n > 0 {
            let height = (usize::BITS - n.leading_zeros() - 1) as usize;
            let subtree_size = (1 << (height + 1)) - 1;
            let peak_idx = cursor + subtree_size - 1;
            if peak_idx < self.nodes.len() {
                peaks.push(self.nodes[peak_idx]);
            }
            cursor += subtree_size;
            n -= 1 << height;
        }
        peaks
    }

    /// Derives the single 32-byte root hash by bagging the peaks together
    pub fn root(&self) -> [u8; 32] {
        let peaks = self.get_peaks();
        if peaks.is_empty() {
            return [0u8; 32];
        }
        let mut acc = peaks[0];
        for peak in peaks.iter().skip(1) {
            acc = goldilocks_hash(&acc, peak);
        }
        acc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mmr_append_and_root() {
        let mut mmr = MerkleMountainRange::new();
        let mut prev_root = [0u8; 32];
        for i in 1u8..=16u8 {
            let leaf = [i; 32];
            mmr.append(leaf);
            let r = mmr.root();
            assert_ne!(r, [0u8; 32]);
            assert_ne!(r, prev_root);
            prev_root = r;
        }
        assert_eq!(mmr.leaf_count, 16);
        assert_eq!(mmr.get_peaks().len(), 1);
    }
}
