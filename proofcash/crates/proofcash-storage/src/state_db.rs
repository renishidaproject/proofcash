//! ProofCash State Database
//!
//! Stores block headers, the active Merkle Mountain Range accumulator,
//! and the spent nullifier index.

use crate::bloom::NullifierBloomFilter;
use proofcash_core::{
    validate_block_header_consensus, BlockHeader, ConsensusError, MerkleMountainRange, Transaction,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StateDatabase {
    /// History of confirmed block headers
    pub headers: Vec<BlockHeader>,
    /// Active state accumulator
    pub mmr: MerkleMountainRange,
    /// Fast bloom filter for unconfirmed nullifiers
    pub bloom: NullifierBloomFilter,
    /// Authoritative set of spent nullifiers
    pub spent_nullifiers: HashSet<[u8; 32]>,
    /// Committed transactions keyed by block height
    #[serde(default)]
    pub block_txs: HashMap<u64, Vec<Transaction>>,
    /// Transaction index keyed by txid -> (block_height, Transaction)
    #[serde(default)]
    pub tx_index: HashMap<[u8; 32], (u64, Transaction)>,
}

impl Default for StateDatabase {
    fn default() -> Self {
        Self::new()
    }
}

impl StateDatabase {
    pub fn new() -> Self {
        let mut db = Self {
            headers: Vec::new(),
            mmr: MerkleMountainRange::new(),
            bloom: NullifierBloomFilter::new(500_000),
            spent_nullifiers: HashSet::new(),
            block_txs: HashMap::new(),
            tx_index: HashMap::new(),
        };
        // Anchor Genesis Block 0 into the chain history
        db.headers.push(BlockHeader::genesis());
        db
    }

    /// Loads serialized chain state from disk if present, otherwise initializes Genesis Block 0.
    pub fn load_or_create(path: &Path) -> Self {
        if let Ok(bytes) = fs::read(path) {
            if let Ok(db) = bincode::deserialize::<StateDatabase>(&bytes) {
                if !db.headers.is_empty() {
                    return db;
                }
            }
        }
        Self::new()
    }

    /// Atomically persists the full state database and MMR to disk via temp file + rename.
    pub fn persist(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let encoded = bincode::serialize(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let tmp_path = path.with_extension("bin.tmp");
        fs::write(&tmp_path, &encoded)?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    /// Checks if a nullifier has already been spent
    pub fn is_nullifier_spent(&self, nullifier: &[u8; 32]) -> bool {
        if !self.bloom.contains(nullifier) {
            return false;
        }
        self.spent_nullifiers.contains(nullifier)
    }

    /// Records a confirmed block and commits its state transitions
    pub fn commit_block(
        &mut self,
        header: BlockHeader,
        new_commitments: &[[u8; 32]],
        spent: &[[u8; 32]],
    ) {
        // 1. Append commitments to MMR
        for c in new_commitments {
            self.mmr.append(*c);
        }

        // 2. Mark nullifiers as spent
        for n in spent {
            self.bloom.insert(n);
            self.spent_nullifiers.insert(*n);
        }

        // 3. Append header
        self.headers.push(header);
    }

    /// Validates block header difficulty target, PoSW work, Median-Time-Past timestamp,
    /// and linkage before committing the block and state transitions.
    pub fn commit_validated_block(
        &mut self,
        header: BlockHeader,
        new_commitments: &[[u8; 32]],
        spent: &[[u8; 32]],
        local_now_secs: u64,
    ) -> Result<(), ConsensusError> {
        validate_block_header_consensus(&self.headers, &header, local_now_secs)?;
        self.commit_block(header, new_commitments, spent);
        Ok(())
    }

    /// Current chain tip block height (Genesis = 0)
    pub fn tip_height(&self) -> u64 {
        if self.headers.is_empty() {
            0
        } else {
            (self.headers.len() - 1) as u64
        }
    }

    /// Current chain tip block identification hash
    pub fn tip_hash(&self) -> [u8; 32] {
        self.headers
            .last()
            .map(|h| h.block_hash())
            .unwrap_or([0u8; 32])
    }

    /// Current active state root
    pub fn state_root(&self) -> [u8; 32] {
        self.mmr.root()
    }

    /// Indexes committed transactions for an already-appended block height.
    pub fn record_block_transactions(&mut self, height: u64, txs: &[Transaction]) {
        if txs.is_empty() {
            return;
        }
        for tx in txs {
            self.tx_index.insert(tx.txid(), (height, tx.clone()));
        }
        self.block_txs.entry(height).or_default().extend(txs.iter().cloned());
    }

    /// Looks up a committed block header by chain height.
    pub fn get_header(&self, height: u64) -> Option<&BlockHeader> {
        self.headers.get(height as usize).filter(|h| h.height == height).or_else(|| {
            self.headers.iter().find(|h| h.height == height)
        })
    }

    /// Looks up a committed block header by its 32-byte block hash.
    pub fn get_header_by_hash(&self, hash: &[u8; 32]) -> Option<&BlockHeader> {
        self.headers.iter().find(|h| &h.block_hash() == hash)
    }

    /// Returns committed transactions included at the specified block height.
    pub fn get_block_txs(&self, height: u64) -> &[Transaction] {
        self.block_txs.get(&height).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// Looks up a committed transaction by its 32-byte txid.
    pub fn get_transaction(&self, txid: &[u8; 32]) -> Option<(u64, &Transaction)> {
        self.tx_index.get(txid).map(|(h, tx)| (*h, tx))
    }

    /// Reorganizes the chain to a heavier candidate branch, enforcing the MAX_REORG_DEPTH finality limit.
    pub fn reorganize_chain(
        &mut self,
        fork_height: u64,
        candidate_headers: Vec<BlockHeader>,
    ) -> Result<u64, proofcash_core::ReorgError> {
        let current_tip = self.tip_height();

        // 1. Enforce hard bounded finality horizon (k = 32 blocks)
        proofcash_core::validate_fork_depth(current_tip, fork_height)?;

        // 2. Extract active branch headers from fork_height + 1 to current tip
        let active_branch: Vec<BlockHeader> = self
            .headers
            .iter()
            .filter(|h| h.height > fork_height)
            .cloned()
            .collect();

        // 3. Verify candidate branch has strictly heavier cumulative thermodynamic work
        proofcash_core::select_heavier_branch(
            current_tip,
            fork_height,
            &active_branch,
            &candidate_headers,
        )?;

        // 4. Truncate headers back to fork point
        let retain_len = (fork_height + 1) as usize;
        if self.headers.len() > retain_len {
            self.headers.truncate(retain_len);
        }

        // 5. Append candidate branch headers
        for h in candidate_headers {
            self.headers.push(h);
        }

        Ok(self.tip_height())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_state_db_commit() {
        let mut db = StateDatabase::new();
        let c1 = [1u8; 32];
        let n1 = [2u8; 32];

        assert!(!db.is_nullifier_spent(&n1));

        let dummy_header = BlockHeader {
            height: 1,
            prev_block_hash: [0; 32],
            state_root: [0; 32],
            nullifier_root: [0; 32],
            recursive_proof: vec![],
            target: [0; 32],
            nonce: 0,
            timestamp: 0,
            reservoir_payout: 0,
        };

        db.commit_block(dummy_header, &[c1], &[n1]);
        assert!(db.is_nullifier_spent(&n1));
        assert_eq!(db.tip_height(), 1);
        assert_ne!(db.state_root(), [0; 32]);
    }

    #[test]
    fn test_state_db_block_and_tx_lookup() {
        let mut db = StateDatabase::new();
        let tx = Transaction {
            nullifiers: vec![[0x33; 32]],
            outputs: vec![],
            commutative_deltas: vec![],
            public_fee: 42,
            zk_proof: vec![1, 2, 3],
        };
        let txid = tx.txid();
        let hdr = BlockHeader {
            height: 1,
            prev_block_hash: db.tip_hash(),
            state_root: db.state_root(),
            nullifier_root: [0; 32],
            recursive_proof: vec![],
            target: [0xFF; 32],
            nonce: 7,
            timestamp: 1_798_729_800,
            reservoir_payout: 100,
        };
        let hdr_hash = hdr.block_hash();
        db.commit_block(hdr, &[], &[[0x33; 32]]);
        db.record_block_transactions(1, &[tx]);

        assert_eq!(db.get_header(1).unwrap().nonce, 7);
        assert_eq!(db.get_header_by_hash(&hdr_hash).unwrap().height, 1);
        assert_eq!(db.get_block_txs(1).len(), 1);
        let (h, found) = db.get_transaction(&txid).unwrap();
        assert_eq!(h, 1);
        assert_eq!(found.public_fee, 42);
    }

    #[test]
    fn test_state_db_persistence_roundtrip() {
        let mut db = StateDatabase::new();
        db.mmr.append([0x42; 32]);
        let temp_file = std::env::temp_dir().join(format!("proofcash_state_test_{}.bin", std::process::id()));
        db.persist(&temp_file).expect("persist should succeed");
        let reloaded = StateDatabase::load_or_create(&temp_file);
        assert_eq!(reloaded.tip_height(), db.tip_height());
        assert_eq!(reloaded.state_root(), db.state_root());
        let _ = std::fs::remove_file(&temp_file);
    }
}
