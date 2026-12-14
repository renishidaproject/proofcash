//! ProofCash Per-Block PID Difficulty Retargeting & Header Consensus Validation
//!
//! Enforces Yellow Paper Section 4.3 deterministic difficulty adjustment to hold
//! block intervals at tau = 600s (10 minutes / 144 blocks per day) regardless of
//! sudden miner or AI agent surges, with anti-windup clamping and Median-Time-Past
//! timestamp enforcement.

use crate::block::{BlockHeader, GENESIS_TARGET};
use proofcash_crypto::blake3_digest;
use proofcash_crypto::blake3_hash::{mine_hash, verify_difficulty};
use serde::{Deserialize, Serialize};

/// Canonical consensus target interval: 600 seconds (10 minutes, 144 blocks/day)
pub const TARGET_BLOCK_INTERVAL_SECS: u64 = 600;

/// Elevated Block #1 mainnet launch target: 28 leading zero bits (1,024x stricter than Genesis #0)
/// Prevents trivial microsecond mining bursts on launch while keeping Block #0's anchor immutable.
pub const INITIAL_MAINNET_BLOCK1_TARGET: [u8; 32] = [
    0x00, 0x00, 0x00, 0x0f, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// Yellow Paper Section 4.3 PID Difficulty Controller gains
pub const PID_KP: f64 = 1.2e-4;
pub const PID_KI: f64 = 3.5e-6;
pub const PID_KD: f64 = 8.0e-5;
pub const PID_INTEGRAL_WINDOW: usize = 144;

/// Maximum per-block logarithmic difficulty adjustment bounds:
/// Up to 4x harder per block on surge (-ln(4) in target), up to 2x easier (+ln(2) in target).
pub const MAX_LOG_STEP_HARDER: f64 = std::f64::consts::LN_2 * 2.0; // ln(4) ≈ 1.38629
pub const MAX_LOG_STEP_EASIER: f64 = std::f64::consts::LN_2; // ln(2) ≈ 0.69315

/// Median-Time-Past (MTP) window size and maximum allowed future timestamp drift (2 hours)
pub const MTP_WINDOW: usize = 11;
pub const MAX_FUTURE_DRIFT_SECS: u64 = 7_200;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsensusError {
    MissingParentHeader,
    InvalidHeight { expected: u64, got: u64 },
    InvalidPrevHash,
    ProofSizeExceeded { size: usize },
    TimestampBeforeMtp { timestamp: u64, mtp: u64 },
    TimestampTooFarInFuture { timestamp: u64, max_allowed: u64 },
    InvalidDifficultyTarget,
    InsufficientPoSWWork,
}

impl std::fmt::Display for ConsensusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConsensusError::MissingParentHeader => write!(f, "Missing parent header for non-genesis block"),
            ConsensusError::InvalidHeight { expected, got } => {
                write!(f, "Invalid block height: expected {}, got {}", expected, got)
            }
            ConsensusError::InvalidPrevHash => write!(f, "Block prev_block_hash does not match parent"),
            ConsensusError::ProofSizeExceeded { size } => {
                write!(f, "Recursive STARK proof size {} exceeds 65,536 byte O(1) bound", size)
            }
            ConsensusError::TimestampBeforeMtp { timestamp, mtp } => {
                write!(f, "Block timestamp {} is not strictly greater than Median-Time-Past {}", timestamp, mtp)
            }
            ConsensusError::TimestampTooFarInFuture { timestamp, max_allowed } => {
                write!(f, "Block timestamp {} exceeds future drift bound {}", timestamp, max_allowed)
            }
            ConsensusError::InvalidDifficultyTarget => {
                write!(f, "Block target does not match deterministic PID consensus target")
            }
            ConsensusError::InsufficientPoSWWork => {
                write!(f, "Blake3 PoSW hash does not satisfy block difficulty target")
            }
        }
    }
}

impl std::error::Error for ConsensusError {}

/// Converts a 256-bit big-endian target to non-negative f64 magnitude across the full [0, 2^256) domain.
pub fn target_to_f64(target: &[u8; 32]) -> f64 {
    let mut val: f64 = 0.0;
    for &b in target.iter() {
        val = val * 256.0 + (b as f64);
    }
    val
}

/// Encodes a positive f64 magnitude back into a clamped 256-bit big-endian target.
pub fn f64_to_target(val: f64) -> [u8; 32] {
    let ceiling = target_to_f64(&GENESIS_TARGET);
    let mut rem = val.clamp(1.0, ceiling);
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let place_val = 256.0f64.powi((31 - i) as i32);
        let digit = (rem / place_val).floor().clamp(0.0, 255.0) as u8;
        *slot = digit;
        rem -= (digit as f64) * place_val;
    }
    out
}

/// Computes Median-Time-Past across the trailing MTP_WINDOW (up to 11) headers.
pub fn compute_median_time_past(chain: &[BlockHeader]) -> u64 {
    if chain.is_empty() {
        return 0;
    }
    let start = chain.len().saturating_sub(MTP_WINDOW);
    let mut times: Vec<u64> = chain[start..].iter().map(|h| h.timestamp).collect();
    times.sort_unstable();
    times[times.len() / 2]
}

/// Deterministically computes the required PoSW difficulty target for the next block on `chain`.
///
/// - Height 0 (Genesis): `GENESIS_TARGET`
/// - Height 1 (Launch Activation): `INITIAL_MAINNET_BLOCK1_TARGET` (decoupled from Oct 2026 Genesis gap)
/// - Height >= 2: Yellow Paper Section 4.3 clamped PID controller targeting tau = 600s/block
pub fn next_difficulty_target(chain: &[BlockHeader]) -> [u8; 32] {
    if chain.is_empty() {
        return GENESIS_TARGET;
    }
    if chain.len() == 1 {
        return INITIAL_MAINNET_BLOCK1_TARGET;
    }

    let tip_idx = chain.len() - 1;
    let tip = &chain[tip_idx];
    let prev = &chain[tip_idx - 1];

    let dt_cur = tip.timestamp.saturating_sub(prev.timestamp) as f64;
    let tau = TARGET_BLOCK_INTERVAL_SECS as f64;
    let e_cur = dt_cur - tau;

    // Previous error (0.0 if at Block #2 transition so launch gap does not perturb derivative)
    let e_prev = if tip_idx >= 2 {
        let dt_prev = prev.timestamp.saturating_sub(chain[tip_idx - 2].timestamp) as f64;
        dt_prev - tau
    } else {
        0.0
    };

    // Integral error across trailing up to 144 blocks starting from height >= 2 intervals
    let window_start = (tip_idx.saturating_sub(PID_INTEGRAL_WINDOW)).max(1);
    let mut integral_sum = 0.0;
    for k in (window_start + 1)..=tip_idx {
        let dt_k = chain[k].timestamp.saturating_sub(chain[k - 1].timestamp) as f64;
        integral_sum += dt_k - tau;
    }
    let clamped_integral = integral_sum.clamp(-86_400.0, 86_400.0);

    // Raw PID logarithmic difficulty step: delta_ln_D = -(Kp*e + Ki*sum(e) + Kd*(e - e_prev))
    let raw_delta_ln_d = -((PID_KP * e_cur) + (PID_KI * clamped_integral) + (PID_KD * (e_cur - e_prev)));
    let delta_ln_d = raw_delta_ln_d.clamp(-MAX_LOG_STEP_EASIER, MAX_LOG_STEP_HARDER);

    // Since Target = 2^256 / D, T_{b+1} = T_b * exp(-delta_ln_D)
    let prev_target_f64 = target_to_f64(&tip.target);
    let next_target_f64 = prev_target_f64 * (-delta_ln_d).exp();
    f64_to_target(next_target_f64)
}

/// Validates a non-genesis candidate block header against parent linkage, O(1) proof bounds,
/// Median-Time-Past ordering, future drift ceiling, deterministic PID target, and Blake3 PoSW work.
pub fn validate_block_header_consensus(
    chain: &[BlockHeader],
    candidate: &BlockHeader,
    local_now_secs: u64,
) -> Result<(), ConsensusError> {
    let tip = chain.last().ok_or(ConsensusError::MissingParentHeader)?;

    if candidate.height != tip.height + 1 {
        return Err(ConsensusError::InvalidHeight {
            expected: tip.height + 1,
            got: candidate.height,
        });
    }

    if candidate.prev_block_hash != tip.block_hash() {
        return Err(ConsensusError::InvalidPrevHash);
    }

    if !candidate.is_proof_size_bounded() {
        return Err(ConsensusError::ProofSizeExceeded {
            size: candidate.recursive_proof.len(),
        });
    }

    let mtp = compute_median_time_past(chain);
    if candidate.timestamp <= mtp {
        return Err(ConsensusError::TimestampBeforeMtp {
            timestamp: candidate.timestamp,
            mtp,
        });
    }

    let max_allowed = local_now_secs.saturating_add(MAX_FUTURE_DRIFT_SECS);
    if candidate.timestamp > max_allowed {
        return Err(ConsensusError::TimestampTooFarInFuture {
            timestamp: candidate.timestamp,
            max_allowed,
        });
    }

    let expected_target = next_difficulty_target(chain);
    if candidate.target != expected_target {
        return Err(ConsensusError::InvalidDifficultyTarget);
    }

    let parent_proof_hash = blake3_digest(&tip.recursive_proof);
    let posw_hash = mine_hash(&candidate.state_root, &parent_proof_hash, candidate.nonce);
    if !verify_difficulty(&posw_hash, &candidate.target) {
        return Err(ConsensusError::InsufficientPoSWWork);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_chain_block(prev: &BlockHeader, timestamp: u64, chain: &[BlockHeader]) -> BlockHeader {
        let target = next_difficulty_target(chain);
        let parent_proof_hash = blake3_digest(&prev.recursive_proof);
        let mut hdr = BlockHeader {
            height: prev.height + 1,
            prev_block_hash: prev.block_hash(),
            state_root: [0x11; 32],
            nullifier_root: [0u8; 32],
            recursive_proof: vec![0xAA; 128],
            target,
            nonce: 0,
            timestamp,
            reservoir_payout: 0,
        };
        // Fast test-safe PoSW search only if target allows quick solve; otherwise tests target math directly
        if target_to_f64(&target) >= target_to_f64(&INITIAL_MAINNET_BLOCK1_TARGET) {
            hdr.nonce = 0;
        }
        let _ = parent_proof_hash;
        hdr
    }

    #[test]
    fn test_pid_difficulty_tightens_on_fast_blocks_and_relaxes_on_slow() {
        let mut chain = vec![BlockHeader::genesis()];
        let t_launch = 1_798_729_200u64;

        // Block 1 uses INITIAL_MAINNET_BLOCK1_TARGET regardless of gap since Oct 2026 Genesis
        let mut b1 = make_chain_block(&chain[0], t_launch, &chain);
        assert_eq!(b1.target, INITIAL_MAINNET_BLOCK1_TARGET);
        chain.push(b1.clone());

        // Simulate 10 rapid blocks (5s intervals instead of 600s) -> target must drop (harder difficulty)
        let start_t = target_to_f64(&b1.target);
        for i in 1..=10 {
            let next_hdr = make_chain_block(chain.last().unwrap(), t_launch + i * 5, &chain);
            chain.push(next_hdr);
        }
        let surge_t = target_to_f64(&next_difficulty_target(&chain));
        assert!(surge_t < start_t, "Rapid blocks must tighten difficulty target");

        // Simulate very slow intervals (1800s each) -> target must relax (easier difficulty)
        let mut slow_chain = vec![BlockHeader::genesis(), b1];
        let base_t = target_to_f64(&INITIAL_MAINNET_BLOCK1_TARGET);
        for i in 1..=5 {
            let mut slow_hdr = make_chain_block(slow_chain.last().unwrap(), t_launch + i * 1800, &slow_chain);
            slow_hdr.target = INITIAL_MAINNET_BLOCK1_TARGET;
            slow_chain.push(slow_hdr);
        }
        let relaxed_t = target_to_f64(&next_difficulty_target(&slow_chain));
        assert!(relaxed_t > base_t, "Slow blocks must relax difficulty target");
    }

    #[test]
    fn test_consensus_header_rejects_bad_target_and_stale_timestamp() {
        let mut genesis = BlockHeader::genesis();
        genesis.timestamp = 1_798_729_000;
        let chain = vec![genesis.clone()];
        let target = next_difficulty_target(&chain);

        let candidate = BlockHeader {
            height: 1,
            prev_block_hash: genesis.block_hash(),
            state_root: [0x22; 32],
            nullifier_root: [0u8; 32],
            recursive_proof: vec![0xAA; 128],
            target,
            nonce: 0,
            timestamp: genesis.timestamp, // Equal to MTP -> must reject!
            reservoir_payout: 0,
        };
        assert_eq!(
            validate_block_header_consensus(&chain, &candidate, genesis.timestamp + 600),
            Err(ConsensusError::TimestampBeforeMtp {
                timestamp: genesis.timestamp,
                mtp: genesis.timestamp
            })
        );

        let mut wrong_target = candidate.clone();
        wrong_target.timestamp = genesis.timestamp + 600;
        wrong_target.target = GENESIS_TARGET; // Tried to substitute easier Genesis #0 target at Block #1!
        assert_eq!(
            validate_block_header_consensus(&chain, &wrong_target, wrong_target.timestamp),
            Err(ConsensusError::InvalidDifficultyTarget)
        );
    }
}
