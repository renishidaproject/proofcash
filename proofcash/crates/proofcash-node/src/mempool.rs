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

        // 1. Mandatory witness-committed ZK spend proof verification
        if tx.zk_proof.is_empty() {
            return Err("ERR_MISSING_ZK_PROOF: Shielded transactions require a valid STARK proof");
        }
        let Ok(zk) = bincode::deserialize::<ZkTransactionProof>(&tx.zk_proof) else {
            return Err("ERR_INVALID_ZK_PROOF: Malformed ZK proof encoding");
        };
        if tx.nullifiers.len() != 1 || tx.nullifiers[0] != zk.public_inputs.nullifier {
            return Err("ERR_INVALID_ZK_PROOF: Transaction nullifier does not match ZK proof");
        }
        if (zk.public_inputs.public_fee as u128) != tx.public_fee {
            return Err("ERR_INVALID_ZK_PROOF: Transaction fee does not match ZK proof");
        }
        if !state_db.is_known_state_root(&zk.public_inputs.state_root) {
            return Err("ERR_UNKNOWN_STATE_ROOT: Spend proof does not anchor to a known L1 MMR root");
        }
        if !tx.outputs.is_empty() && tx.outputs.len() != zk.public_inputs.output_values.len() {
            return Err("ERR_INVALID_ZK_PROOF: Output count does not match ZK proof");
        }
        if !ShieldedSpendAir::verify_transaction_proof(&zk) {
            return Err("ERR_INVALID_ZK_PROOF: Cryptographic STARK/FRI verification failed");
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
    use proofcash_circuits::{ShieldedSpendAir, SpendPublicInputs, SpendWitness};
    use proofcash_core::BlockHeader;
    use proofcash_crypto::{goldilocks_hash, GoldilocksField};

    fn make_funded_db_and_tx(
        sk: [u8; 32],
        blinding_r: [u8; 32],
        input_value: u64,
        fee: u64,
    ) -> (StateDatabase, Transaction, ZkTransactionProof) {
        let mut db = StateDatabase::new();
        let leaf = ShieldedSpendAir::compute_note_commitment(input_value, &blinding_r);
        let dummy_hdr = BlockHeader {
            height: 1,
            prev_block_hash: db.tip_hash(),
            state_root: [0u8; 32],
            nullifier_root: [0u8; 32],
            recursive_proof: vec![],
            target: [0xFF; 32],
            nonce: 0,
            timestamp: db.headers[0].timestamp + 600,
            reservoir_payout: 0,
        };
        db.commit_block(dummy_hdr, &[leaf], &[]);
        let state_root = db.state_root();
        let (mmr_path, mmr_dirs) = db.mmr.proof_for_leaf(0).unwrap();

        let mut idx_bytes = [0u8; 32];
        idx_bytes[0..8].copy_from_slice(&0u64.to_le_bytes());
        let nullifier = goldilocks_hash(&sk, &idx_bytes);
        let out_val = input_value - fee;

        let witness = SpendWitness {
            secret_key: sk,
            leaf_index: 0,
            input_value,
            blinding_r,
            mmr_path,
            mmr_dirs,
            output_limbs: vec![[
                GoldilocksField::new(out_val),
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
            ]],
        };
        let public = SpendPublicInputs {
            nullifier,
            state_root,
            output_values: vec![out_val],
            public_fee: fee,
            net_delta: 0,
        };
        let zk = ShieldedSpendAir::prove_transaction(&witness, &public).unwrap();
        let tx = Transaction {
            nullifiers: vec![nullifier],
            outputs: vec![],
            commutative_deltas: vec![],
            public_fee: fee as u128,
            zk_proof: bincode::serialize(&zk).unwrap(),
        };
        (db, tx, zk)
    }

    #[test]
    fn test_mempool_double_spend_rejection() {
        let mut mempool = Mempool::new();
        let (db, tx1, _) = make_funded_db_and_tx([0x11u8; 32], [0x21u8; 32], 1000, 10);

        let mut tx2 = tx1.clone();
        tx2.public_fee = 20; // Same nullifier, different fee

        assert!(mempool.insert(tx1, &db).is_ok());
        assert!(mempool.insert(tx2, &db).is_err());

        // Also reject missing/empty zk_proof outright
        let unproved = Transaction {
            nullifiers: vec![[0x99; 32]],
            outputs: vec![],
            commutative_deltas: vec![],
            public_fee: 10,
            zk_proof: vec![],
        };
        assert_eq!(
            mempool.insert(unproved, &db).unwrap_err(),
            "ERR_MISSING_ZK_PROOF: Shielded transactions require a valid STARK proof"
        );
    }

    #[test]
    fn test_mempool_verifies_real_zk_proof_and_rejects_tampered() {
        let mut mempool = Mempool::new();
        let (db, valid_tx, valid_zk) = make_funded_db_and_tx([0x44u8; 32], [0x22u8; 32], 1000, 100);
        assert!(mempool.insert(valid_tx, &db).is_ok());

        let mut forged_zk = valid_zk;
        let mid = forged_zk.p3_proof_bytes.len() / 2;
        forged_zk.p3_proof_bytes[mid] ^= 1;
        let forged_tx = Transaction {
            nullifiers: vec![forged_zk.public_inputs.nullifier],
            outputs: vec![],
            commutative_deltas: vec![],
            public_fee: 100,
            zk_proof: bincode::serialize(&forged_zk).unwrap(),
        };
        let mut fresh_mp = Mempool::new();
        assert_eq!(
            fresh_mp.insert(forged_tx, &db).unwrap_err(),
            "ERR_INVALID_ZK_PROOF: Cryptographic STARK/FRI verification failed"
        );
    }

    #[test]
    fn known_open_forged_spend_proof_must_be_rejected() {
        let mut mempool = Mempool::new();
        let db = StateDatabase::new();

        // Attacker fabricates a proof against an uncommitted/non-existent state root `[0xDE; 32]`
        // and tries to spend a coin that does not exist on L1.
        let sk = [0xAAu8; 32];
        let mut idx_bytes = [0u8; 32];
        idx_bytes[0..8].copy_from_slice(&0u64.to_le_bytes());
        let nullifier = goldilocks_hash(&sk, &idx_bytes);
        let out_val = 999_900u64;
        let witness = SpendWitness {
            secret_key: sk,
            leaf_index: 0,
            input_value: 1_000_000,
            blinding_r: [0xBBu8; 32],
            mmr_path: vec![],
            mmr_dirs: vec![],
            output_limbs: vec![[
                GoldilocksField::new(out_val & 0xFFFF),
                GoldilocksField::new((out_val >> 16) & 0xFFFF),
                GoldilocksField::new((out_val >> 32) & 0xFFFF),
                GoldilocksField::new((out_val >> 48) & 0xFFFF),
            ]],
        };
        let public = SpendPublicInputs {
            nullifier,
            state_root: [0u8; 32], // Zero root bypass must be rejected by mempool!
            output_values: vec![999_900],
            public_fee: 100,
            net_delta: 0,
        };
        let zk = ShieldedSpendAir::prove_transaction(&witness, &public).unwrap();
        let forged_tx = Transaction {
            nullifiers: vec![nullifier],
            outputs: vec![],
            commutative_deltas: vec![],
            public_fee: 100,
            zk_proof: bincode::serialize(&zk).unwrap(),
        };
        assert_eq!(
            mempool.insert(forged_tx, &db).unwrap_err(),
            "ERR_UNKNOWN_STATE_ROOT: Spend proof does not anchor to a known L1 MMR root"
        );
    }
}
