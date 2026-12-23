//! Proof-of-Succinct-Work (PoSW) Mining Engine
//!
//! Solves the memory-hard Blake3 thermodynamic puzzle, executes continuous
//! decay reward calculations, regulates the PID Fee Reservoir, and packages
//! the recursive O(1) state proof.

use proofcash_circuits::{
    RecursiveFriProver, RecursiveFriVerifier, RecursiveProofPayload, ShieldedSpendAir,
};
use proofcash_core::{
    compute_median_time_past, next_difficulty_target, BlockHeader, PicoJoules,
    PICO_JOULES_PER_PCASH, Transaction,
};
use proofcash_crypto::blake3_digest;
use proofcash_crypto::blake3_hash::verify_difficulty;
use proofcash_engine::PidFeeReservoir;
use proofcash_storage::{StateDatabase, MAX_PICO_JOULES};

pub struct PoSWMiner {
    pub miner_address: [u8; 32],
    pub reservoir: PidFeeReservoir,
}

impl Default for PoSWMiner {
    fn default() -> Self {
        Self::new([0x88; 32])
    }
}

impl PoSWMiner {
    pub fn new(miner_address: [u8; 32]) -> Self {
        Self {
            miner_address,
            reservoir: PidFeeReservoir::default(),
        }
    }

    /// Computes continuous per-block subsidy deterministically in pure integer fixed-point math:
    /// `R(b) = 100 * exp(-1.0e-7 * b) PCASH` (zero `f64` cross-platform divergence).
    pub fn calculate_block_subsidy(height: u64) -> PicoJoules {
        const SCALE: u128 = 1_000_000_000_000; // 1e12 fixed-point precision
        const EXP_NEG_1: u128 = 367_879_441_171; // round(exp(-1) * 1e12)
        const UNIT_HEIGHT: u64 = 10_000_000; // 1.0 / 1.0e-7

        let int_part = height / UNIT_HEIGHT;
        if int_part >= 28 {
            return 0;
        }
        let rem = (height % UNIT_HEIGHT) as u128;
        let f_scaled = rem * (SCALE / (UNIT_HEIGHT as u128)); // f * 1e12 in [0, 1e12)

        // Alternating Taylor series for exp(-f) on [0, 1) to 12 terms (error < 1e-9)
        let mut term: u128 = SCALE;
        let mut sum: i128 = SCALE as i128;
        for k in 1..=12u128 {
            term = term.saturating_mul(f_scaled) / (SCALE * k);
            if k % 2 == 1 {
                sum -= term as i128;
            } else {
                sum += term as i128;
            }
        }
        let mut factor = sum.max(0) as u128;
        for _ in 0..int_part {
            factor = factor.saturating_mul(EXP_NEG_1) / SCALE;
        }

        let r0: u128 = 100u128 * PICO_JOULES_PER_PCASH;
        // Split r0 = 100 * 10^12 to avoid u128 overflow: (r0 / SCALE) * factor
        let whole_units = r0 / SCALE; // = 100
        whole_units.saturating_mul(factor)
    }

    /// Mines the next block from pending transactions at a fixed header timestamp.
    pub fn mine_block(
        &mut self,
        state_db: &mut StateDatabase,
        transactions: &[Transaction],
        difficulty_target: [u8; 32],
    ) -> BlockHeader {
        let mtp = compute_median_time_past(&state_db.headers);
        let default_ts = state_db
            .headers
            .last()
            .map(|h| h.timestamp.saturating_add(600))
            .unwrap_or(1814367600)
            .max(mtp.saturating_add(1));
        self.mine_block_at_timestamp(state_db, transactions, difficulty_target, default_ts)
    }

    /// Mines the next block with timestamp committed BEFORE the PoSW v2 nonce loop.
    pub fn mine_block_at_timestamp(
        &mut self,
        state_db: &mut StateDatabase,
        transactions: &[Transaction],
        difficulty_target: [u8; 32],
        timestamp_now: u64,
    ) -> BlockHeader {
        let height = state_db.tip_height() + 1;
        let prev_hash = state_db
            .headers
            .last()
            .map(|h| h.block_hash())
            .unwrap_or([0u8; 32]);

        let mtp = compute_median_time_past(&state_db.headers);
        let target_ts = timestamp_now.max(mtp.saturating_add(1));

        // 1. Process fees & PID Reservoir (integer fixed-point, clamped to hard supply cap)
        let total_fees: PicoJoules = transactions.iter().map(|tx| tx.public_fee).sum();
        self.reservoir.deposit_fee(total_fees);

        let remaining_cap = MAX_PICO_JOULES.saturating_sub(state_db.total_emitted_pj);
        let base_subsidy = Self::calculate_block_subsidy(height).min(remaining_cap);
        let raw_reservoir_payout = self
            .reservoir
            .calculate_and_emit_payout(100, 100, base_subsidy);
        let reservoir_payout = raw_reservoir_payout.min(remaining_cap.saturating_sub(base_subsidy));

        // 2. Collect transaction outputs + miner coinbase output commitment + nullifiers
        let mut new_commitments = Vec::new();
        let mut spent_nullifiers = Vec::new();

        let coinbase_val_pj = base_subsidy.saturating_add(reservoir_payout);
        if coinbase_val_pj > 0 {
            let coinbase_blind = blake3_digest(
                &[
                    b"ProofCash_COINBASE_v2".as_slice(),
                    &height.to_le_bytes(),
                    &self.miner_address,
                ]
                .concat(),
            );
            let coinbase_val_u64 = coinbase_val_pj.min(u64::MAX as u128) as u64;
            new_commitments.push(ShieldedSpendAir::compute_note_commitment(
                coinbase_val_u64,
                &coinbase_blind,
            ));
        }

        for tx in transactions {
            for out in &tx.outputs {
                new_commitments.push(out.commitment);
            }
            for n in &tx.nullifiers {
                spent_nullifiers.push(*n);
            }
        }

        // Compute projected post-block MMR root without mutating db before committing undo snapshot
        let mut projected_mmr = state_db.mmr.clone();
        for c in &new_commitments {
            projected_mmr.append(*c);
        }
        let state_root = projected_mmr.root();

        // 3. Real Goldilocks+Ext2 DEEP-FRI recursive O(1) proof generation
        let parent_state_root = state_db
            .headers
            .last()
            .map(|h| h.state_root)
            .unwrap_or([0u8; 32]);
        let parent_proof_hash = state_db
            .headers
            .last()
            .map(|h| blake3_digest(&h.recursive_proof))
            .unwrap_or([0x55; 32]);
        let fri_payload = RecursiveFriProver::prove_inductive_step(
            &state_root,
            &parent_state_root,
            &parent_proof_hash,
        );
        let recursive_proof = bincode::serialize(&fri_payload).unwrap_or_default();

        // 4. Thermodynamic PoSW v2 Mining Loop (binds ALL header fields including timestamp)
        let mut header = BlockHeader {
            height,
            prev_block_hash: prev_hash,
            state_root,
            nullifier_root: [0; 32],
            recursive_proof,
            target: difficulty_target,
            nonce: 0,
            timestamp: target_ts,
            reservoir_payout,
        };
        loop {
            let hash = header.pow_hash(&parent_proof_hash);
            if verify_difficulty(&hash, &difficulty_target) {
                break;
            }
            header.nonce = header.nonce.wrapping_add(1);
        }

        // Commit header, MMR commitments, nullifiers, coinbase miner, and undo snapshot atomically
        state_db.commit_block(header.clone(), &new_commitments, &spent_nullifiers);
        state_db.record_block_transactions(header.height, transactions);
        state_db.record_block_miner(header.height, self.miner_address);

        header
    }

    /// Verifies the recursive DEEP-FRI state proof embedded in a mined block header against its parent.
    pub fn verify_header_recursive_proof(prev: &BlockHeader, curr: &BlockHeader) -> bool {
        let Ok(payload) = bincode::deserialize::<RecursiveProofPayload>(&curr.recursive_proof) else {
            return false;
        };
        let parent_proof_hash = blake3_digest(&prev.recursive_proof);
        RecursiveFriVerifier::verify_inductive_step(
            &curr.state_root,
            &prev.state_root,
            &parent_proof_hash,
            &payload,
        )
    }

    /// Mines the next block using deterministic per-block integer PID consensus difficulty retargeting,
    /// fixing `timestamp_now` strictly before searching for the PoSW v2 nonce.
    pub fn mine_next_consensus_block(
        &mut self,
        state_db: &mut StateDatabase,
        transactions: &[Transaction],
        timestamp_now: u64,
    ) -> BlockHeader {
        let difficulty_target = next_difficulty_target(&state_db.headers);
        self.mine_block_at_timestamp(state_db, transactions, difficulty_target, timestamp_now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_continuous_subsidy_decay() {
        let b0 = PoSWMiner::calculate_block_subsidy(0);
        let b1000 = PoSWMiner::calculate_block_subsidy(1000);
        assert_eq!(b0, 100 * PICO_JOULES_PER_PCASH);
        assert!(b1000 < b0);
    }

    #[test]
    fn test_mine_single_block() {
        let mut miner = PoSWMiner::default();
        let mut db = StateDatabase::new();
        let target = [0xFF; 32]; // Very easy target for test

        let prev = db.headers.last().cloned().unwrap();
        let header = miner.mine_block(&mut db, &[], target);
        assert_eq!(header.height, 1);
        assert_eq!(db.tip_height(), 1);
        assert!(PoSWMiner::verify_header_recursive_proof(&prev, &header));
    }
}
