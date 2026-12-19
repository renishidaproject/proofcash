//! Proof-of-Succinct-Work (PoSW) Mining Engine
//!
//! Solves the memory-hard Blake3 thermodynamic puzzle, executes continuous
//! decay reward calculations, regulates the PID Fee Reservoir, and packages
//! the recursive O(1) state proof.

use proofcash_circuits::{RecursiveFriProver, RecursiveFriVerifier, RecursiveProofPayload};
use proofcash_core::{
    compute_median_time_past, next_difficulty_target, BlockHeader, PicoJoules,
    PICO_JOULES_PER_PCASH, Transaction,
};
use proofcash_crypto::blake3_digest;
use proofcash_crypto::blake3_hash::{mine_hash, verify_difficulty};
use proofcash_engine::PidFeeReservoir;
use proofcash_storage::StateDatabase;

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

    /// Computes continuous per-block subsidy: R(b) = 100 * exp(-1.0e-7 * b) PCASH
    pub fn calculate_block_subsidy(height: u64) -> PicoJoules {
        let r0 = 100.0 * (PICO_JOULES_PER_PCASH as f64);
        let lambda = 1.0e-7;
        let decay = (-lambda * (height as f64)).exp();
        (r0 * decay) as PicoJoules
    }

    /// Mines the next block from pending transactions
    pub fn mine_block(
        &mut self,
        state_db: &mut StateDatabase,
        transactions: &[Transaction],
        difficulty_target: [u8; 32],
    ) -> BlockHeader {
        let height = state_db.tip_height() + 1;
        let prev_hash = state_db
            .headers
            .last()
            .map(|h| h.block_hash())
            .unwrap_or([0u8; 32]);

        // 1. Process fees & PID Reservoir
        let total_fees: PicoJoules = transactions.iter().map(|tx| tx.public_fee).sum();
        self.reservoir.deposit_fee(total_fees);

        let base_subsidy = Self::calculate_block_subsidy(height);
        // Estimate payout (assuming 100% normal difficulty)
        let reservoir_payout = self.reservoir.calculate_and_emit_payout(100.0, 100.0, base_subsidy);

        // 2. Commit new transaction outputs to MMR
        let mut new_commitments = Vec::new();
        let mut spent_nullifiers = Vec::new();

        for tx in transactions {
            for out in &tx.outputs {
                new_commitments.push(out.commitment);
            }
            for n in &tx.nullifiers {
                spent_nullifiers.push(*n);
            }
        }

        for c in &new_commitments {
            state_db.mmr.append(*c);
        }
        let state_root = state_db.state_root();

        // 3. Real Goldilocks FRI recursive O(1) proof generation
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

        // 4. Thermodynamic Mining Loop (Blake3 nonce search — strict PoSW difficulty enforcement)
        let mut nonce = 0u64;
        loop {
            let hash = mine_hash(&state_root, &parent_proof_hash, nonce);
            if verify_difficulty(&hash, &difficulty_target) {
                break;
            }
            nonce = nonce.wrapping_add(1);
        }

        let mtp = compute_median_time_past(&state_db.headers);
        let target_ts = state_db
            .headers
            .last()
            .map(|h| h.timestamp.saturating_add(600))
            .unwrap_or(1798729200)
            .max(mtp.saturating_add(1));

        let header = BlockHeader {
            height,
            prev_block_hash: prev_hash,
            state_root,
            nullifier_root: [0; 32],
            recursive_proof,
            target: difficulty_target,
            nonce,
            timestamp: target_ts,
            reservoir_payout,
        };

        // Commit header, nullifiers, and block transactions to state database
        state_db.commit_block(header.clone(), &[], &spent_nullifiers);
        state_db.record_block_transactions(header.height, transactions);

        header
    }

    /// Verifies the recursive FRI state proof embedded in a mined block header against its parent.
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

    /// Mines the next block using deterministic per-block PID consensus difficulty retargeting.
    pub fn mine_next_consensus_block(
        &mut self,
        state_db: &mut StateDatabase,
        transactions: &[Transaction],
        timestamp_now: u64,
    ) -> BlockHeader {
        let difficulty_target = next_difficulty_target(&state_db.headers);
        let mut header = self.mine_block(state_db, transactions, difficulty_target);
        let mtp = compute_median_time_past(&state_db.headers[..state_db.headers.len().saturating_sub(1)]);
        header.timestamp = timestamp_now.max(mtp.saturating_add(1));
        if let Some(last) = state_db.headers.last_mut() {
            last.timestamp = header.timestamp;
        }
        header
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
