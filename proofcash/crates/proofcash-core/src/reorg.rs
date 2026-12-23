//! ProofCash Anti-51% Re-Org Resistance & Finality Engine
//!
//! Enforces a bounded finality horizon (k = 32 blocks ~ 5.3 hours at 600s target block time),
//! cumulative thermodynamic PoSW work chain-selection, and dynamic peer quorum
//! checks to prevent split-brain partition deadlocks during major internet outages.

use crate::block::BlockHeader;
use serde::{Deserialize, Serialize};

/// Maximum allowable reorganization depth under normal network operation.
/// Any fork attempting to rewrite state older than 32 blocks is strictly rejected
/// when connected to a verified peer quorum.
pub const MAX_REORG_DEPTH: u64 = 32;

/// Minimum number of independent peers required to enforce strict finality cutoff.
pub const MIN_QUORUM_PEERS: usize = 3;

/// Epoch boundary length in blocks (720 blocks = 5 days at 600s target block interval).
pub const EPOCH_LENGTH_BLOCKS: u64 = 720;

/// Errors returned during chain reorganization validation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReorgError {
    /// The proposed fork point is deeper than MAX_REORG_DEPTH under quorum.
    ForkTooDeep { depth: u64, max_allowed: u64 },
    /// Candidate branch has equal or less cumulative thermodynamic work.
    InsufficientWork { active_work: u128, candidate_work: u128 },
    /// Fork point height is higher than the candidate branch tip.
    InvalidForkPoint { fork_point: u64, candidate_tip: u64 },
    /// Candidate branch contains invalid header linkage.
    BrokenLinkage { height: u64 },
    /// Emergency partition detected without sufficient work disparity.
    PartitionRecoveryRejected { active_work: u128, candidate_work: u128 },
    /// Candidate block header failed consensus rules (PoW, timestamp, or target).
    InvalidCandidateHeader { height: u64 },
    /// Candidate block contains an invalid transaction or forged ZK proof.
    InvalidCandidateTransaction { height: u64 },
}

impl std::fmt::Display for ReorgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReorgError::ForkTooDeep { depth, max_allowed } => {
                write!(
                    f,
                    "Fork depth {} exceeds maximum allowable finality horizon {}",
                    depth, max_allowed
                )
            }
            ReorgError::InsufficientWork { active_work, candidate_work } => {
                write!(
                    f,
                    "Candidate branch work ({}) is not strictly greater than active branch work ({})",
                    candidate_work, active_work
                )
            }
            ReorgError::InvalidForkPoint { fork_point, candidate_tip } => {
                write!(
                    f,
                    "Fork point {} cannot be greater than candidate tip {}",
                    fork_point, candidate_tip
                )
            }
            ReorgError::BrokenLinkage { height } => {
                write!(f, "Broken cryptographic linkage at block height {}", height)
            }
            ReorgError::PartitionRecoveryRejected { active_work, candidate_work } => {
                write!(
                    f,
                    "Partition recovery requires at least 2x work advantage. Active: {}, Candidate: {}",
                    active_work, candidate_work
                )
            }
            ReorgError::InvalidCandidateHeader { height } => {
                write!(f, "Candidate header failed consensus verification at block height {}", height)
            }
            ReorgError::InvalidCandidateTransaction { height } => {
                write!(f, "Candidate block contained invalid transaction at height {}", height)
            }
        }
    }
}

impl std::error::Error for ReorgError {}

/// Calculates the normalized thermodynamic work value for a given PoSW target.
/// Lower target value = higher difficulty = higher thermodynamic work.
pub fn compute_block_work(target: &[u8; 32]) -> u128 {
    let mut high_bytes = [0u8; 16];
    high_bytes.copy_from_slice(&target[0..16]);
    let target_high = u128::from_be_bytes(high_bytes);

    if target_high == 0 {
        u128::MAX
    } else {
        u128::MAX / target_high
    }
}

/// Computes the total cumulative thermodynamic work across a branch of block headers.
pub fn compute_branch_cumulative_work(headers: &[BlockHeader]) -> u128 {
    headers
        .iter()
        .fold(0u128, |acc, h| acc.saturating_add(compute_block_work(&h.target)))
}

/// Validates that a proposed fork does not exceed the maximum allowable re-org depth,
/// taking into account peer quorum and partition recovery states.
pub fn validate_fork_depth_adaptive(
    current_tip: u64,
    fork_height: u64,
    peer_count: usize,
    active_work: u128,
    candidate_work: u128,
) -> Result<(), ReorgError> {
    let depth = current_tip.saturating_sub(fork_height);

    // If depth is within standard 32-block window, allow work evaluation
    if depth <= MAX_REORG_DEPTH {
        return Ok(());
    }

    // Deep Re-Org (> 32 blocks):
    // If the node was operating with a healthy peer quorum (>= 3 independent seeds),
    // strictly REJECT to preserve exchange finality.
    if peer_count >= MIN_QUORUM_PEERS {
        return Err(ReorgError::ForkTooDeep {
            depth,
            max_allowed: MAX_REORG_DEPTH,
        });
    }

    // Partition Recovery Mode (node was isolated with < 3 peers):
    // Permit reconciliation ONLY IF candidate branch has >= 2.0x heavier thermodynamic work,
    // proving it represents the overwhelming majority of the global network.
    if candidate_work >= active_work.saturating_mul(2) {
        Ok(())
    } else {
        Err(ReorgError::PartitionRecoveryRejected {
            active_work,
            candidate_work,
        })
    }
}

/// Validates standard fork depth under normal quorum
pub fn validate_fork_depth(current_tip: u64, fork_height: u64) -> Result<(), ReorgError> {
    validate_fork_depth_adaptive(current_tip, fork_height, MIN_QUORUM_PEERS, 1, 1)
}

/// Checks if a given block height constitutes an epoch boundary checkpoint.
pub fn is_epoch_checkpoint(height: u64) -> bool {
    height > 0 && height % EPOCH_LENGTH_BLOCKS == 0
}

/// Determines whether a candidate branch should replace the active branch based on
/// cumulative thermodynamic work and the adaptive finality horizon.
pub fn select_heavier_branch_adaptive(
    current_tip: u64,
    fork_height: u64,
    peer_count: usize,
    active_branch: &[BlockHeader],
    candidate_branch: &[BlockHeader],
) -> Result<bool, ReorgError> {
    // 1. Validate candidate branch cryptographic linkage
    for i in 1..candidate_branch.len() {
        if candidate_branch[i].prev_block_hash != candidate_branch[i - 1].block_hash() {
            return Err(ReorgError::BrokenLinkage {
                height: candidate_branch[i].height,
            });
        }
    }

    // 2. Compute cumulative thermodynamic PoSW work
    let active_work = compute_branch_cumulative_work(active_branch);
    let candidate_work = compute_branch_cumulative_work(candidate_branch);

    // 3. Enforce adaptive finality horizon
    validate_fork_depth_adaptive(current_tip, fork_height, peer_count, active_work, candidate_work)?;

    if candidate_work > active_work {
        Ok(true)
    } else {
        Err(ReorgError::InsufficientWork {
            active_work,
            candidate_work,
        })
    }
}

pub fn select_heavier_branch(
    current_tip: u64,
    fork_height: u64,
    active_branch: &[BlockHeader],
    candidate_branch: &[BlockHeader],
) -> Result<bool, ReorgError> {
    select_heavier_branch_adaptive(
        current_tip,
        fork_height,
        MIN_QUORUM_PEERS,
        active_branch,
        candidate_branch,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bounded_finality_horizon_under_quorum() {
        let current_tip = 100;

        // 32-block depth should succeed under quorum
        assert!(validate_fork_depth(current_tip, 68).is_ok());

        // 33-block depth MUST be rejected under normal quorum
        let result = validate_fork_depth(current_tip, 67);
        assert_eq!(
            result,
            Err(ReorgError::ForkTooDeep {
                depth: 33,
                max_allowed: 32,
            })
        );
    }

    #[test]
    fn test_partition_recovery_with_2x_work() {
        let current_tip = 100;
        let fork_height = 50; // 50 blocks deep (> 32)
        let isolated_peer_count = 1; // Node was partitioned

        let active_work = 1_000_000;
        let candidate_work_sufficient = 2_500_000; // > 2x
        let candidate_work_insufficient = 1_200_000; // < 2x

        // Must permit recovery when candidate has > 2x work from global majority
        assert!(validate_fork_depth_adaptive(
            current_tip,
            fork_height,
            isolated_peer_count,
            active_work,
            candidate_work_sufficient
        ).is_ok());

        // Must reject recovery if candidate does not have overwhelming 2x work
        assert!(validate_fork_depth_adaptive(
            current_tip,
            fork_height,
            isolated_peer_count,
            active_work,
            candidate_work_insufficient
        ).is_err());
    }
}
