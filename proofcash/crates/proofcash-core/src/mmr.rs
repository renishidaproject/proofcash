use proofcash_crypto::goldilocks_hash_node;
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
            let parent_hash = goldilocks_hash_node(&self.nodes[left_idx], &self.nodes[current_idx]);
            self.nodes.push(parent_hash);
            current_idx = self.nodes.len() - 1;
        }

        leaf_idx
    }

    /// Returns the flattened `nodes` index corresponding to 0-based leaf ordinal `leaf_pos`.
    pub fn leaf_node_index(&self, leaf_pos: usize) -> Option<usize> {
        if leaf_pos >= self.leaf_count {
            return None;
        }
        let idx = leaf_pos.checked_mul(2)?.checked_sub(leaf_pos.count_ones() as usize)?;
        if idx < self.nodes.len() {
            Some(idx)
        } else {
            None
        }
    }

    /// Returns the 32-byte commitment stored at 0-based leaf ordinal `leaf_pos`.
    pub fn leaf_hash(&self, leaf_pos: usize) -> Option<[u8; 32]> {
        self.leaf_node_index(leaf_pos).map(|idx| self.nodes[idx])
    }

    /// Finds the first 0-based leaf ordinal matching `commitment` in the MMR.
    pub fn find_leaf_position(&self, commitment: &[u8; 32]) -> Option<usize> {
        for pos in 0..self.leaf_count {
            if self.leaf_hash(pos).as_ref() == Some(commitment) {
                return Some(pos);
            }
        }
        None
    }

    /// Returns `(siblings, cur_is_right)` authenticating the leaf at 0-based ordinal `leaf_pos`
    /// all the way up to `self.root()` using exact `goldilocks_hash_node` peak bagging.
    pub fn proof_for_leaf(&self, leaf_pos: usize) -> Option<(Vec<[u8; 32]>, Vec<bool>)> {
        if leaf_pos >= self.leaf_count {
            return None;
        }
        // Locate mountain containing `leaf_pos` and gather all mountain roots
        let mut peaks = Vec::new();
        let mut n = self.leaf_count;
        let mut node_cursor = 0usize;
        let mut leaf_cursor = 0usize;
        let mut target_info: Option<(usize, usize, usize, usize)> = None; // (peak_idx, m_node_start, m_height, local_leaf)

        while n > 0 {
            let height = (usize::BITS - n.leading_zeros() - 1) as usize;
            let subtree_leaves = 1usize << height;
            let subtree_size = (1usize << (height + 1)) - 1;
            let peak_idx = node_cursor + subtree_size - 1;
            if peak_idx >= self.nodes.len() {
                return None;
            }
            if leaf_pos >= leaf_cursor && leaf_pos < leaf_cursor + subtree_leaves {
                target_info = Some((peaks.len(), node_cursor, height, leaf_pos - leaf_cursor));
            }
            peaks.push(self.nodes[peak_idx]);
            node_cursor += subtree_size;
            leaf_cursor += subtree_leaves;
            n -= subtree_leaves;
        }

        let (peak_ord, mut sub_start, mut h, mut local_pos) = target_info?;
        let mut siblings = Vec::new();
        let mut cur_is_right = Vec::new();

        // Ascend perfect binary tree of height `h` from bottom to mountain peak
        let mut level_sibs = Vec::with_capacity(h);
        let mut level_is_right = Vec::with_capacity(h);
        while h > 0 {
            let half_leaves = 1usize << (h - 1);
            let left_sub_size = (1usize << h) - 1;
            if local_pos < half_leaves {
                // Target is in left subtree; sibling is right subtree peak
                let right_peak = sub_start + 2 * left_sub_size - 1;
                level_sibs.push(self.nodes[right_peak]);
                level_is_right.push(false);
            } else {
                // Target is in right subtree; sibling is left subtree peak
                let left_peak = sub_start + left_sub_size - 1;
                level_sibs.push(self.nodes[left_peak]);
                level_is_right.push(true);
                sub_start += left_sub_size;
                local_pos -= half_leaves;
            }
            h -= 1;
        }
        // Reverse so path goes leaf -> peak
        for (s, d) in level_sibs.into_iter().rev().zip(level_is_right.into_iter().rev()) {
            siblings.push(s);
            cur_is_right.push(d);
        }

        // Bag remaining peaks matching `root()`: acc = peaks[0]; for p in peaks[1..]: acc = hash(acc, p)
        if peak_ord > 0 {
            let mut left_bag = peaks[0];
            for p in peaks.iter().take(peak_ord).skip(1) {
                left_bag = goldilocks_hash_node(&left_bag, p);
            }
            siblings.push(left_bag);
            cur_is_right.push(true);
        }
        for p in peaks.iter().skip(peak_ord + 1) {
            siblings.push(*p);
            cur_is_right.push(false);
        }

        Some((siblings, cur_is_right))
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
            acc = goldilocks_hash_node(&acc, peak);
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

    #[test]
    fn test_mmr_proof_for_every_leaf_across_irregular_counts() {
        for count in [1usize, 2, 3, 5, 7, 8, 11, 16] {
            let mut mmr = MerkleMountainRange::new();
            let leaves: Vec<[u8; 32]> = (0..count)
                .map(|i| {
                    let mut l = [0u8; 32];
                    l[0..8].copy_from_slice(&(i as u64 + 100).to_le_bytes());
                    l
                })
                .collect();
            for &l in &leaves {
                mmr.append(l);
            }
            let expected_root = mmr.root();
            for (pos, &leaf) in leaves.iter().enumerate() {
                let (sibs, dirs) = mmr.proof_for_leaf(pos).unwrap();
                let mut cur = leaf;
                for (sib, is_right) in sibs.iter().zip(dirs.iter()) {
                    cur = if *is_right {
                        goldilocks_hash_node(sib, &cur)
                    } else {
                        goldilocks_hash_node(&cur, sib)
                    };
                }
                assert_eq!(cur, expected_root, "MMR proof mismatch for count={} pos={}", count, pos);
            }
        }
    }

    #[test]
    fn test_mmr_leaf_node_index_and_lookup() {
        let mut mmr = MerkleMountainRange::new();
        let mut expected_indices = Vec::new();
        let mut leaves = Vec::new();
        for i in 0..64u64 {
            let mut leaf = [0u8; 32];
            leaf[0..8].copy_from_slice(&(i + 1).to_le_bytes());
            expected_indices.push(mmr.append(leaf));
            leaves.push(leaf);
        }
        for pos in 0..64usize {
            assert_eq!(mmr.leaf_node_index(pos), Some(expected_indices[pos]));
            assert_eq!(mmr.leaf_hash(pos), Some(leaves[pos]));
            assert_eq!(mmr.find_leaf_position(&leaves[pos]), Some(pos));
        }
        assert_eq!(mmr.leaf_node_index(64), None);
        assert_eq!(mmr.find_leaf_position(&[0xFF; 32]), None);
    }
}
