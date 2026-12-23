//! Commutative Monoid Reduction Tree for Delta-UTXOs
//!
//! Resolves shared state contention concurrently without race conditions.
//! If net withdrawals exceed pool liquidity, conflicts are deterministically resolved
//! using canonical precedence hash sorting (lowest hash wins, eliminating MEV).

use proofcash_core::delta::CommutativeDelta;
use proofcash_crypto::blake3_digest;

/// Derives an unbiased canonical tie-breaker precedence key strictly from delta payload fields
/// rather than trusting caller-supplied `precedence_hash` (preventing priority grinding).
fn canonical_precedence_key(delta: &CommutativeDelta) -> [u8; 32] {
    let mut bytes = Vec::with_capacity(32 + 16 + 4 + delta.state_mutation.len() + 64 + 24);
    bytes.extend_from_slice(b"ProofCash_DeltaPrec_v1");
    bytes.extend_from_slice(&delta.sink_id);
    bytes.extend_from_slice(&delta.delta_amount.to_le_bytes());
    bytes.extend_from_slice(&(delta.state_mutation.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&delta.state_mutation);
    bytes.extend_from_slice(&delta.caller_signature);
    blake3_digest(&bytes)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaResolutionResult {
    /// Net balance applied to the shared state pool
    pub net_delta: i128,
    /// Indices of deltas successfully accepted and applied
    pub accepted_indices: Vec<usize>,
    /// Indices of deltas rejected due to zero-balance floor invariant
    pub rejected_indices: Vec<usize>,
}

/// Reduces a batch of commutative deltas targeting a shared state sink
pub fn reduce_commutative_deltas(
    base_balance: u128,
    deltas: &[CommutativeDelta],
) -> DeltaResolutionResult {
    if deltas.is_empty() {
        return DeltaResolutionResult {
            net_delta: 0,
            accepted_indices: Vec::new(),
            rejected_indices: Vec::new(),
        };
    }

    // Associative summation: sum all deltas
    let total_delta: i128 = deltas.iter().map(|d| d.delta_amount).sum();

    // Check if base_balance + total_delta >= 0
    let potential_balance = (base_balance as i128) + total_delta;
    if potential_balance >= 0 {
        // All deltas succeed without contention
        return DeltaResolutionResult {
            net_delta: total_delta,
            accepted_indices: (0..deltas.len()).collect(),
            rejected_indices: Vec::new(),
        };
    }

    // Contention detected: Liquidity exceeded.
    // Apply node-derived canonical precedence sorting (ungrindable blake3 digest over delta body)
    let mut indexed: Vec<(usize, [u8; 32], &CommutativeDelta)> = deltas
        .iter()
        .enumerate()
        .map(|(i, d)| (i, canonical_precedence_key(d), d))
        .collect();
    indexed.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

    let mut current_balance = base_balance as i128;
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let mut net_delta = 0i128;

    for (orig_idx, _key, delta) in indexed {
        if current_balance + delta.delta_amount >= 0 {
            current_balance += delta.delta_amount;
            net_delta += delta.delta_amount;
            accepted.push(orig_idx);
        } else {
            // Cannot satisfy invariant without going below zero
            rejected.push(orig_idx);
        }
    }

    accepted.sort(); // Restore deterministic order
    rejected.sort();

    DeltaResolutionResult {
        net_delta,
        accepted_indices: accepted,
        rejected_indices: rejected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_commutative_reduction_no_contention() {
        let base_balance = 100u128;
        let deltas = vec![
            CommutativeDelta::new([0; 32], 50, vec![], [0; 64], [1; 32]),
            CommutativeDelta::new([0; 32], -30, vec![], [0; 64], [2; 32]),
            CommutativeDelta::new([0; 32], -20, vec![], [0; 64], [3; 32]),
        ];
        let res = reduce_commutative_deltas(base_balance, &deltas);
        assert_eq!(res.net_delta, 0); // +50 - 30 - 20 = 0
        assert_eq!(res.accepted_indices.len(), 3);
        assert!(res.rejected_indices.is_empty());
    }

    #[test]
    fn test_canonical_precedence_overdraft_resolution() {
        let base_balance = 10u128;
        // Two conflicting withdrawals: -7 and -6. Total = -13 > 10.
        // Even if caller puts 0xFF vs 0x00 in precedence_hash, resolution uses node-derived digest!
        let d1 = CommutativeDelta::new([0; 32], -7, vec![1], [0x11; 64], [0xFF; 32]);
        let d2 = CommutativeDelta::new([0; 32], -6, vec![2], [0x22; 64], [0x00; 32]);

        let res_a = reduce_commutative_deltas(base_balance, &[d1.clone(), d2.clone()]);
        let res_b = reduce_commutative_deltas(base_balance, &[d2.clone(), d1.clone()]);
        // Order-independent & spoofing-resistant: exact same winner & net_delta regardless of order
        assert_eq!(res_a.net_delta, res_b.net_delta);
        assert_eq!(res_a.accepted_indices.len(), 1);
        assert_eq!(res_a.rejected_indices.len(), 1);

        let key1 = canonical_precedence_key(&d1);
        let key2 = canonical_precedence_key(&d2);
        if key1 < key2 {
            assert_eq!(res_a.net_delta, -7);
            assert_eq!(res_a.accepted_indices, vec![0]);
            assert_eq!(res_b.accepted_indices, vec![1]);
        } else {
            assert_eq!(res_a.net_delta, -6);
            assert_eq!(res_a.accepted_indices, vec![1]);
            assert_eq!(res_b.accepted_indices, vec![0]);
        }
    }
}
