//! ProofCash Per-Block PID Difficulty Retargeting & Header Consensus Validation
//!
//! Enforces Yellow Paper Section 4.3 deterministic difficulty adjustment to hold
//! block intervals at tau = 600s (10 minutes / 144 blocks per day) regardless of
//! sudden miner or AI agent surges, with anti-windup clamping and Median-Time-Past
//! timestamp enforcement.

use crate::block::{BlockHeader, GENESIS_TARGET};
use proofcash_crypto::blake3_digest;
use proofcash_crypto::blake3_hash::verify_difficulty;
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

/// Yellow Paper Section 4.3 deterministic integer PID controller gains (numerator / 10_000_000):
/// Kp = 1.2e-4 (1200 / 1e7), Ki = 3.5e-6 (35 / 1e7), Kd = 8.0e-5 (800 / 1e7).
pub const PID_GAIN_SCALE: i128 = 10_000_000;
pub const PID_KP_NUM: i128 = 1_200;
pub const PID_KI_NUM: i128 = 35;
pub const PID_KD_NUM: i128 = 800;
pub const PID_INTEGRAL_WINDOW: usize = 144;

/// Q32.32 fixed-point constants for deterministic integer `exp()` without IEEE-754 floats.
const ONE_Q32: i128 = 1i128 << 32;
const LN2_Q32: i128 = 2_977_044_472; // round(ln(2) * 2^32) -> max 2x easier
const LN4_Q32: i128 = 5_954_088_943; // round(ln(4) * 2^32) -> max 4x harder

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

/// Deterministic integer Q32.32 fixed-point exponential `exp(x_q32)` for `x in [-ln(4), ln(2)]`.
/// Reduces `y = x / 8` so `|y| <= 0.174`, evaluates 8-term Taylor series, then squares 3 times.
/// Zero floating-point operations: bit-for-bit identical across all CPU architectures.
fn exp_q32(x_q32: i128) -> u128 {
    let clamped = x_q32.clamp(-LN4_Q32, LN2_Q32);
    if clamped == 0 {
        return ONE_Q32 as u128;
    }
    let y = clamped / 8;
    let mut sum = ONE_Q32;
    let mut term = ONE_Q32;
    for k in 1..=8i128 {
        term = (term * y) / (ONE_Q32 * k);
        sum += term;
    }
    let mut acc = sum;
    for _ in 0..3 {
        acc = (acc * acc) >> 32;
    }
    acc.max(1) as u128
}

/// Scales a 256-bit big-endian target by a Q32.32 multiplier (`factor_q32 / 2^32`) in exact
/// 320-bit integer arithmetic and clamps to `[1, GENESIS_TARGET]`.
fn scale_target_q32(target: &[u8; 32], factor_q32: u128) -> [u8; 32] {
    let mut limbs = [0u64; 4];
    for i in 0..4 {
        let be_idx = (3 - i) * 8;
        limbs[i] = u64::from_be_bytes(target[be_idx..be_idx + 8].try_into().unwrap());
    }
    let mut prod = [0u64; 5];
    let mut carry = 0u128;
    for i in 0..4 {
        let p = (limbs[i] as u128) * factor_q32 + carry;
        prod[i] = p as u64;
        carry = p >> 64;
    }
    prod[4] = carry as u64;
    if (prod[4] >> 32) != 0 {
        return GENESIS_TARGET;
    }
    let mut scaled = [0u64; 4];
    for i in 0..4 {
        scaled[i] = (prod[i] >> 32) | (prod[i + 1] << 32);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        let be_idx = (3 - i) * 8;
        out[be_idx..be_idx + 8].copy_from_slice(&scaled[i].to_be_bytes());
    }
    if out > GENESIS_TARGET {
        GENESIS_TARGET
    } else if out == [0u8; 32] {
        let mut min_t = [0u8; 32];
        min_t[31] = 1;
        min_t
    } else {
        out
    }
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
/// - Height 1 & 2 (Launch Activation): `INITIAL_MAINNET_BLOCK1_TARGET` (isolating the pre-launch gap
///   until two post-activation timestamps exist to measure a real block interval)
/// - Height >= 3: Deterministic integer Q32.32 clamped PID controller targeting tau = 600s/block
pub fn next_difficulty_target(chain: &[BlockHeader]) -> [u8; 32] {
    if chain.is_empty() {
        return GENESIS_TARGET;
    }
    if chain.len() <= 2 {
        return INITIAL_MAINNET_BLOCK1_TARGET;
    }

    let tip_idx = chain.len() - 1;
    let tip = &chain[tip_idx];
    let prev = &chain[tip_idx - 1];

    let max_dt = 86_400i128 * 365;
    let tau = TARGET_BLOCK_INTERVAL_SECS as i128;
    let dt_cur = (tip.timestamp.saturating_sub(prev.timestamp) as i128).min(max_dt);
    let e_cur = dt_cur - tau;

    // Previous error (0 until tip_idx >= 3 so Block 0 -> Block 1 pre-launch gap never enters derivative)
    let e_prev = if tip_idx >= 3 {
        let dt_prev = (prev.timestamp.saturating_sub(chain[tip_idx - 2].timestamp) as i128).min(max_dt);
        dt_prev - tau
    } else {
        e_cur
    };

    // Integral error across trailing up to 144 blocks starting from height >= 2 intervals
    let window_start = (tip_idx.saturating_sub(PID_INTEGRAL_WINDOW)).max(1);
    let mut integral_sum: i128 = 0;
    for k in (window_start + 1)..=tip_idx {
        let dt_k = (chain[k].timestamp.saturating_sub(chain[k - 1].timestamp) as i128).min(max_dt);
        integral_sum += dt_k - tau;
    }
    let clamped_integral = integral_sum.clamp(-86_400, 86_400);

    // Deterministic integer PID step in Q32.32:
    // delta_ln_D = -(Kp*e + Ki*sum(e) + Kd*(e - e_prev))
    let raw_scaled = -((PID_KP_NUM * e_cur) + (PID_KI_NUM * clamped_integral) + (PID_KD_NUM * (e_cur - e_prev)));
    let neg_delta_ln_d_q32 = ((-raw_scaled) * ONE_Q32) / PID_GAIN_SCALE;

    // Since Target = 2^256 / D, T_{b+1} = T_b * exp(-delta_ln_D)
    let factor_q32 = exp_q32(neg_delta_ln_d_q32);
    scale_target_q32(&tip.target, factor_q32)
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
    let posw_hash = candidate.pow_hash(&parent_proof_hash);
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
        let hdr = BlockHeader {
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
        let _ = parent_proof_hash;
        hdr
    }

    #[test]
    fn test_pid_difficulty_tightens_on_fast_blocks_and_relaxes_on_slow() {
        let mut chain = vec![BlockHeader::genesis()];
        let t_launch = 1_798_729_200u64;

        // Block 1 and Block 2 both use INITIAL_MAINNET_BLOCK1_TARGET, decoupling Oct 2026 Genesis gap
        let b1 = make_chain_block(&chain[0], t_launch, &chain);
        assert_eq!(b1.target, INITIAL_MAINNET_BLOCK1_TARGET);
        chain.push(b1.clone());

        let b2_exact = make_chain_block(&b1, t_launch + TARGET_BLOCK_INTERVAL_SECS, &chain);
        assert_eq!(b2_exact.target, b1.target);
        let mut exact_chain = chain.clone();
        exact_chain.push(b2_exact.clone());
        // Constant 600s interval at Block 3 must keep target bit-for-bit identical
        let b3_exact = make_chain_block(&b2_exact, t_launch + 2 * TARGET_BLOCK_INTERVAL_SECS, &exact_chain);
        assert_eq!(b3_exact.target, b1.target);

        // Simulate 10 rapid blocks (5s intervals instead of 600s) -> target must drop (harder difficulty)
        for i in 1..=10 {
            let next_hdr = make_chain_block(chain.last().unwrap(), t_launch + i * 5, &chain);
            chain.push(next_hdr);
        }
        let surge_t = next_difficulty_target(&chain);
        assert!(surge_t < b1.target, "Rapid blocks must tighten difficulty target");

        // Simulate very slow intervals (1800s each) -> target must relax (easier difficulty)
        let mut slow_chain = vec![BlockHeader::genesis(), b1];
        for i in 1..=5 {
            let mut slow_hdr = make_chain_block(slow_chain.last().unwrap(), t_launch + i * 1800, &slow_chain);
            slow_hdr.target = INITIAL_MAINNET_BLOCK1_TARGET;
            slow_chain.push(slow_hdr);
        }
        let relaxed_t = next_difficulty_target(&slow_chain);
        assert!(relaxed_t > INITIAL_MAINNET_BLOCK1_TARGET, "Slow blocks must relax difficulty target");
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
