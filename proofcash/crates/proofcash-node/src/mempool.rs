//! Transaction Mempool for ProofCash
//!
//! Validates incoming transactions, performs sub-microsecond nullifier checks,
//! and orders transactions for parallel block proposal.

use proofcash_circuits::{ShieldedSpendAir, ZkTransactionProof};
use proofcash_core::Transaction;
use proofcash_storage::StateDatabase;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Default)]
pub struct Mempool {
    /// Pending transactions keyed by transaction hash (txid)
    transactions: HashMap<[u8; 32], Transaction>,
    /// Unconfirmed nullifiers currently locked by pending transactions
    pending_nullifiers: HashSet<[u8; 32]>,
}

const MAX_MEMPOOL_TXS: usize = 50_000;

impl Mempool {
    pub fn new() -> Self {
        Self {
            transactions: HashMap::new(),
            pending_nullifiers: HashSet::new(),
        }
    }

    /// Validates and admits a transaction to the mempool
    pub fn insert(
        &mut self,
        tx: Transaction,
        state_db: &StateDatabase,
    ) -> Result<[u8; 32], &'static str> {
        if !tx.is_structurally_valid() {
            return Err("Transaction structurally invalid");
        }

        // Enforce real cryptographic ZK spend proof verification when proof bytes are attached
        if !tx.zk_proof.is_empty() {
            let Ok(zk) = bincode::deserialize::<ZkTransactionProof>(&tx.zk_proof) else {
                return Err("ERR_INVALID_ZK_PROOF: Malformed ZK proof encoding");
            };
            if !ShieldedSpendAir::verify_transaction_proof(&zk)
                || (zk.public_inputs.public_fee as u128) != tx.public_fee
                || !tx.nullifiers.contains(&zk.public_inputs.nullifier)
            {
                return Err("ERR_INVALID_ZK_PROOF: Cryptographic STARK/FRI verification failed");
            }
        }

        if self.transactions.len() >= MAX_MEMPOOL_TXS {
            return Err("Mempool capacity ceiling reached");
        }

        let txid = tx.txid();
        if self.transactions.contains_key(&txid) {
            return Ok(txid); // Already present
        }

        // Check for duplicate nullifiers within the same tx and double-spends against L1/mempool
        let mut seen_in_tx = HashSet::with_capacity(tx.nullifiers.len());
        for nullifier in &tx.nullifiers {
            if !seen_in_tx.insert(*nullifier) {
                return Err("Double-spend detected: duplicate nullifier inside transaction");
            }
            if state_db.is_nullifier_spent(nullifier) {
                return Err("Double-spend detected: nullifier already spent on L1");
            }
            if self.pending_nullifiers.contains(nullifier) {
                return Err("Double-spend detected: nullifier already pending in mempool");
            }
        }

        // Lock nullifiers and admit transaction
        for nullifier in &tx.nullifiers {
            self.pending_nullifiers.insert(*nullifier);
        }
        self.transactions.insert(txid, tx);

        Ok(txid)
    }

    /// Drains a batch of transactions for block proposal
    pub fn drain_batch(&mut self, max_count: usize) -> Vec<Transaction> {
        let mut batch = Vec::new();
        let txids: Vec<[u8; 32]> = self.transactions.keys().take(max_count).copied().collect();

        for txid in txids {
            if let Some(tx) = self.transactions.remove(&txid) {
                for n in &tx.nullifiers {
                    self.pending_nullifiers.remove(n);
                }
                batch.push(tx);
            }
        }
        batch
    }

    pub fn len(&self) -> usize {
        self.transactions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.transactions.is_empty()
    }

    /// Returns pending transaction hashes currently in the mempool.
    pub fn txids(&self) -> Vec<[u8; 32]> {
        self.transactions.keys().copied().collect()
    }

    /// Looks up a pending mempool transaction by its 32-byte txid.
    pub fn get(&self, txid: &[u8; 32]) -> Option<&Transaction> {
        self.transactions.get(txid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mempool_double_spend_rejection() {
        let mut mempool = Mempool::new();
        let db = StateDatabase::new();

        let tx1 = Transaction {
            nullifiers: vec![[0x11; 32]],
            outputs: vec![],
            commutative_deltas: vec![],
            public_fee: 10,
            zk_proof: vec![],
        };

        let tx2 = Transaction {
            nullifiers: vec![[0x11; 32]], // Same nullifier!
            outputs: vec![],
            commutative_deltas: vec![],
            public_fee: 20,
            zk_proof: vec![],
        };

        assert!(mempool.insert(tx1, &db).is_ok());
        assert!(mempool.insert(tx2, &db).is_err());
    }

    #[test]
    fn test_mempool_verifies_real_zk_proof_and_rejects_tampered() {
        use proofcash_circuits::{ShieldedSpendAir, SpendPublicInputs, SpendWitness};
        use proofcash_crypto::{goldilocks_hash, GoldilocksField};

        let mut mempool = Mempool::new();
        let db = StateDatabase::new();

        let sk = [0x44u8; 32];
        let mut idx_bytes = [0u8; 32];
        idx_bytes[0..8].copy_from_slice(&1u64.to_le_bytes());
        let nullifier = goldilocks_hash(&sk, &idx_bytes);

        let witness = SpendWitness {
            secret_key: sk,
            leaf_index: 1,
            input_value: 1000,
            blinding_r: [0x22u8; 32],
            mmr_path: vec![],
            output_limbs: vec![[GoldilocksField::new(900), GoldilocksField::ZERO, GoldilocksField::ZERO, GoldilocksField::ZERO]],
        };
        let public = SpendPublicInputs {
            nullifier,
            state_root: [0u8; 32],
            output_values: vec![900],
            public_fee: 100,
            net_delta: 0,
        };
        let zk = ShieldedSpendAir::prove_transaction(&witness, &public).unwrap();
        let zk_bytes = bincode::serialize(&zk).unwrap();

        let valid_tx = Transaction {
            nullifiers: vec![nullifier],
            outputs: vec![],
            commutative_deltas: vec![],
            public_fee: 100,
            zk_proof: zk_bytes.clone(),
        };
        assert!(mempool.insert(valid_tx, &db).is_ok());

        let mut idx2_bytes = [0u8; 32];
        idx2_bytes[0..8].copy_from_slice(&2u64.to_le_bytes());
        let nullifier2 = goldilocks_hash(&sk, &idx2_bytes);
        let witness2 = SpendWitness {
            secret_key: sk,
            leaf_index: 2,
            input_value: 1000,
            blinding_r: [0x22u8; 32],
            mmr_path: vec![],
            output_limbs: vec![[GoldilocksField::new(900), GoldilocksField::ZERO, GoldilocksField::ZERO, GoldilocksField::ZERO]],
        };
        let public2 = SpendPublicInputs {
            nullifier: nullifier2,
            state_root: [0u8; 32],
            output_values: vec![900],
            public_fee: 100,
            net_delta: 0,
        };
        let mut forged_zk = ShieldedSpendAir::prove_transaction(&witness2, &public2).unwrap();
        forged_zk.fri_proof.final_poly_coeffs[0] ^= 1;
        let forged_bytes = bincode::serialize(&forged_zk).unwrap();
        let invalid_tx = Transaction {
            nullifiers: vec![nullifier2],
            outputs: vec![],
            commutative_deltas: vec![],
            public_fee: 100,
            zk_proof: forged_bytes,
        };
        assert_eq!(
            mempool.insert(invalid_tx, &db).unwrap_err(),
            "ERR_INVALID_ZK_PROOF: Cryptographic STARK/FRI verification failed"
        );
    }
}
