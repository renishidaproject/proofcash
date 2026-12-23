//! ProofCash State Database
//!
//! Stores block headers, the active Merkle Mountain Range accumulator,
//! historical state roots, emitted supply accounting, undo logs for atomic
//! re-org rollback/replay, and the spent nullifier index.

use crate::bloom::NullifierBloomFilter;
use proofcash_core::{
    block::GENESIS_STATE_ROOT, output::PICO_JOULES_PER_PCASH,
    validate_and_apply_channel_action_for_network, validate_block_header_consensus, BlockHeader,
    ChannelAction, ChannelError, ChannelState, ChannelTransitionResult, ConsensusError,
    MerkleMountainRange, ReorgError, Transaction,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard protocol supply ceiling: 1,000,000,000 PCASH = 10^21 pico-Joules.
pub const MAX_PICO_JOULES: u128 = 1_000_000_000u128 * PICO_JOULES_PER_PCASH;

/// Versioned disk format header for `state.bin` v2 (adds persistent `block_miners`).
pub const STATE_DB_MAGIC_V2: &[u8; 5] = b"PCDB\x02";

/// Legacy v1 disk schema (prior to `block_miners`), retained strictly for seamless auto-migration.
#[derive(Deserialize)]
struct LegacyStateDatabaseV1 {
    headers: Vec<BlockHeader>,
    mmr: MerkleMountainRange,
    bloom: NullifierBloomFilter,
    spent_nullifiers: HashSet<[u8; 32]>,
    #[serde(default)]
    historical_state_roots: HashSet<[u8; 32]>,
    #[serde(default)]
    total_emitted_pj: u128,
    #[serde(default)]
    undo_log: Vec<BlockUndo>,
    #[serde(default)]
    channels: HashMap<[u8; 32], ChannelState>,
    #[serde(default)]
    block_txs: HashMap<u64, Vec<Transaction>>,
    #[serde(default)]
    tx_index: HashMap<[u8; 32], (u64, Transaction)>,
}

/// Reversible snapshot delta captured before each committed block for exact reorg rollback.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockUndo {
    pub height: u64,
    pub prev_mmr_nodes_len: usize,
    pub prev_mmr_leaf_count: usize,
    pub prev_total_emitted_pj: u128,
    pub added_nullifiers: Vec<[u8; 32]>,
    pub added_state_roots: Vec<[u8; 32]>,
    /// Prior snapshot `(channel_id, previous_state)` for every channel touched in this block.
    #[serde(default)]
    pub channel_undos: Vec<([u8; 32], Option<ChannelState>)>,
}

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
    /// Historical and current committed MMR state roots valid for spend proofs
    #[serde(default)]
    pub historical_state_roots: HashSet<[u8; 32]>,
    /// Cumulative base emission + reservoir payouts committed across active chain (<= MAX_PICO_JOULES)
    #[serde(default)]
    pub total_emitted_pj: u128,
    /// Undo snapshots for blocks `height >= 1`
    #[serde(default)]
    pub undo_log: Vec<BlockUndo>,
    /// Active and closed Layer-1 unidirectional payment channels keyed by `channel_id`
    #[serde(default)]
    pub channels: HashMap<[u8; 32], ChannelState>,
    /// Committed transactions keyed by block height
    #[serde(default)]
    pub block_txs: HashMap<u64, Vec<Transaction>>,
    /// Transaction index keyed by txid -> (block_height, Transaction)
    #[serde(default)]
    pub tx_index: HashMap<[u8; 32], (u64, Transaction)>,
    /// Coinbase miner address keyed by block height for zero-trust P2P MMR `state_root` verification
    #[serde(default)]
    pub block_miners: HashMap<u64, [u8; 32]>,
}

impl Default for StateDatabase {
    fn default() -> Self {
        Self::new()
    }
}

impl StateDatabase {
    pub fn new() -> Self {
        let mut historical_state_roots = HashSet::new();
        historical_state_roots.insert(GENESIS_STATE_ROOT);
        let mut db = Self {
            headers: Vec::new(),
            mmr: MerkleMountainRange::new(),
            bloom: NullifierBloomFilter::new(500_000),
            spent_nullifiers: HashSet::new(),
            historical_state_roots,
            total_emitted_pj: 0,
            undo_log: Vec::new(),
            channels: HashMap::new(),
            block_txs: HashMap::new(),
            tx_index: HashMap::new(),
            block_miners: HashMap::new(),
        };
        // Anchor Genesis Block 0 into the chain history
        db.headers.push(BlockHeader::genesis());
        db
    }

    /// Loads serialized chain state from disk if present and valid.
    /// Supports versioned `PCDB\x02` (`block_miners` persisted) and auto-migrates legacy v1 files.
    /// Corrupt or truncated files are preserved with a `.corrupt.<ts>` suffix before re-initializing Genesis.
    pub fn load_or_create(path: &Path) -> Self {
        if path.exists() {
            match fs::read(path) {
                Ok(bytes) => {
                    let loaded: Option<StateDatabase> = if bytes.starts_with(STATE_DB_MAGIC_V2) {
                        bincode::deserialize::<StateDatabase>(&bytes[STATE_DB_MAGIC_V2.len()..]).ok()
                    } else {
                        bincode::deserialize::<LegacyStateDatabaseV1>(&bytes)
                            .ok()
                            .map(|old| StateDatabase {
                                headers: old.headers,
                                mmr: old.mmr,
                                bloom: old.bloom,
                                spent_nullifiers: old.spent_nullifiers,
                                historical_state_roots: old.historical_state_roots,
                                total_emitted_pj: old.total_emitted_pj,
                                undo_log: old.undo_log,
                                channels: old.channels,
                                block_txs: old.block_txs,
                                tx_index: old.tx_index,
                                block_miners: HashMap::new(),
                            })
                    };
                    if let Some(mut db) = loaded {
                        if !db.headers.is_empty() {
                            if db.historical_state_roots.is_empty() {
                                for h in &db.headers {
                                    db.historical_state_roots.insert(h.state_root);
                                }
                                let cur_root = db.mmr.root();
                                if cur_root != [0u8; 32] {
                                    db.historical_state_roots.insert(cur_root);
                                }
                            }
                            return db;
                        }
                    }
                }
                Err(_) => {}
            }
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let backup = path.with_extension(format!("bin.corrupt.{}", ts));
            let _ = fs::rename(path, &backup);
        }
        Self::new()
    }

    /// Atomically persists versioned `PCDB\x02` chain state to disk via temp file + `fsync` + rename.
    pub fn persist(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let body = bincode::serialize(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let mut encoded = Vec::with_capacity(STATE_DB_MAGIC_V2.len() + body.len());
        encoded.extend_from_slice(STATE_DB_MAGIC_V2);
        encoded.extend_from_slice(&body);
        let tmp_path = path.with_extension("bin.tmp");
        {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&encoded)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    /// Returns `true` if `root` is a known non-zero MMR state root from the active chain history.
    pub fn is_known_state_root(&self, root: &[u8; 32]) -> bool {
        if *root == [0u8; 32] {
            return false;
        }
        self.historical_state_roots.contains(root) || self.mmr.root() == *root
    }

    /// Checks if a nullifier has already been spent
    pub fn is_nullifier_spent(&self, nullifier: &[u8; 32]) -> bool {
        if !self.bloom.contains(nullifier) {
            return false;
        }
        self.spent_nullifiers.contains(nullifier)
    }

    /// Records a confirmed block and commits its state transitions, capturing an undo snapshot.
    pub fn commit_block(
        &mut self,
        header: BlockHeader,
        new_commitments: &[[u8; 32]],
        spent: &[[u8; 32]],
    ) {
        let prev_mmr_nodes_len = self.mmr.nodes.len();
        let prev_mmr_leaf_count = self.mmr.leaf_count;
        let prev_total_emitted_pj = self.total_emitted_pj;

        // 1. Append commitments to MMR
        for c in new_commitments {
            self.mmr.append(*c);
        }

        // 2. Mark nullifiers as spent (track only newly added for accurate rollback)
        let mut added_nullifiers = Vec::new();
        for n in spent {
            self.bloom.insert(n);
            if self.spent_nullifiers.insert(*n) {
                added_nullifiers.push(*n);
            }
        }

        // 3. Track historical state roots (record only newly added for accurate rollback)
        let mut added_state_roots = Vec::new();
        let post_mmr_root = self.mmr.root();
        if post_mmr_root != [0u8; 32] && self.historical_state_roots.insert(post_mmr_root) {
            added_state_roots.push(post_mmr_root);
        }
        if header.state_root != [0u8; 32] && self.historical_state_roots.insert(header.state_root) {
            added_state_roots.push(header.state_root);
        }

        // 4. Advance supply emission accounting clamped to hard protocol cap
        self.total_emitted_pj = self
            .total_emitted_pj
            .saturating_add(header.reservoir_payout)
            .min(MAX_PICO_JOULES);

        let block_height = header.height;
        self.undo_log.push(BlockUndo {
            height: block_height,
            prev_mmr_nodes_len,
            prev_mmr_leaf_count,
            prev_total_emitted_pj,
            added_nullifiers,
            added_state_roots,
            channel_undos: Vec::new(),
        });

        // 5. Append header
        self.headers.push(header);
    }

    /// Validates block header difficulty target, PoSW v2 work, Median-Time-Past timestamp,
    /// hard supply cap, and linkage before committing the block and state transitions.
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
        self.block_txs
            .entry(height)
            .or_default()
            .extend(txs.iter().cloned());
    }

    /// Records the coinbase miner address for `height` so P2P full-block sync can verify `state_root`.
    pub fn record_block_miner(&mut self, height: u64, miner_address: [u8; 32]) {
        self.block_miners.insert(height, miner_address);
    }

    /// Looks up the recorded coinbase miner address for `height`.
    pub fn get_block_miner(&self, height: u64) -> Option<[u8; 32]> {
        self.block_miners.get(&height).copied()
    }

    /// Looks up a committed block header by chain height.
    pub fn get_header(&self, height: u64) -> Option<&BlockHeader> {
        self.headers
            .get(height as usize)
            .filter(|h| h.height == height)
            .or_else(|| self.headers.iter().find(|h| h.height == height))
    }

    /// Looks up a committed block header by its 32-byte block hash.
    pub fn get_header_by_hash(&self, hash: &[u8; 32]) -> Option<&BlockHeader> {
        self.headers.iter().find(|h| &h.block_hash() == hash)
    }

    /// Returns committed transactions included at the specified block height.
    pub fn get_block_txs(&self, height: u64) -> &[Transaction] {
        self.block_txs
            .get(&height)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Looks up a committed Layer-1 payment channel by its 32-byte `channel_id`.
    pub fn get_channel(&self, channel_id: &[u8; 32]) -> Option<&ChannelState> {
        self.channels.get(channel_id)
    }

    /// Validates and applies a Layer-1 `ChannelAction` against the latest block height
    /// and active network, recording its previous state in the latest block's `BlockUndo`
    /// so any subsequent re-org restores channel state atomically.
    pub fn apply_channel_action_for_latest_block(
        &mut self,
        action: &ChannelAction,
        network: &str,
    ) -> Result<ChannelTransitionResult, ChannelError> {
        let height = self.tip_height();
        let ch_id = *action.channel_id();
        let prev = self.channels.get(&ch_id).cloned();
        let res = validate_and_apply_channel_action_for_network(
            &mut self.channels,
            action,
            height,
            network,
        )?;
        if let Some(last_undo) = self.undo_log.iter_mut().rev().find(|u| u.height == height) {
            last_undo.channel_undos.push((ch_id, prev));
        }
        Ok(res)
    }

    /// Looks up a committed transaction by its 32-byte txid.
    pub fn get_transaction(&self, txid: &[u8; 32]) -> Option<(u64, &Transaction)> {
        self.tx_index.get(txid).map(|(h, tx)| (*h, tx))
    }

    /// Rebuilds the unconfirmed nullifier Bloom filter strictly from authoritative `spent_nullifiers`.
    fn rebuild_bloom(&mut self) {
        let mut fresh = NullifierBloomFilter::new(500_000);
        for n in &self.spent_nullifiers {
            fresh.insert(n);
        }
        self.bloom = fresh;
    }

    /// Rolls back MMR, nullifiers, Bloom filter, transaction index, emission total, and
    /// historical state roots strictly back to `fork_height` using recorded `BlockUndo` entries.
    fn rollback_to_height(&mut self, fork_height: u64) {
        while let Some(last_hdr) = self.headers.last() {
            if last_hdr.height <= fork_height {
                break;
            }
            let h = last_hdr.height;
            self.headers.pop();

            if let Some(undo_idx) = self.undo_log.iter().rposition(|u| u.height == h) {
                let undo = self.undo_log.remove(undo_idx);
                self.mmr.nodes.truncate(undo.prev_mmr_nodes_len);
                self.mmr.leaf_count = undo.prev_mmr_leaf_count;
                self.total_emitted_pj = undo.prev_total_emitted_pj;
                for n in undo.added_nullifiers {
                    self.spent_nullifiers.remove(&n);
                }
                for r in undo.added_state_roots {
                    self.historical_state_roots.remove(&r);
                }
                // Roll back channel state transitions in exact reverse application order
                for (ch_id, prev_state) in undo.channel_undos.into_iter().rev() {
                    match prev_state {
                        Some(st) => {
                            self.channels.insert(ch_id, st);
                        }
                        None => {
                            self.channels.remove(&ch_id);
                        }
                    }
                }
            }

            if let Some(removed_txs) = self.block_txs.remove(&h) {
                for tx in removed_txs {
                    self.tx_index.remove(&tx.txid());
                }
            }
            self.block_miners.remove(&h);
        }
        // Always ensure Genesis root stays present if height 0 remains
        if !self.headers.is_empty() {
            self.historical_state_roots.insert(self.headers[0].state_root);
        }
        self.rebuild_bloom();
    }

    /// Reorganizes the chain to a heavier, consensus-validated candidate branch,
    /// enforcing `MAX_REORG_DEPTH` and performing full atomic state rollback and replay.
    pub fn reorganize_chain(
        &mut self,
        fork_height: u64,
        candidate_headers: Vec<BlockHeader>,
    ) -> Result<u64, ReorgError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(u64::MAX / 2);
        self.reorganize_chain_at_time(fork_height, candidate_headers, Vec::new(), now_secs)
    }

    /// Reorganizes the chain with full consensus validation of every candidate header,
    /// atomic state rollback of orphaned blocks, and replay of candidate block payloads.
    pub fn reorganize_chain_at_time(
        &mut self,
        fork_height: u64,
        candidate_headers: Vec<BlockHeader>,
        candidate_block_payloads: Vec<(Vec<[u8; 32]>, Vec<[u8; 32]>, Vec<Transaction>)>,
        local_now_secs: u64,
    ) -> Result<u64, ReorgError> {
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

        // 3. Verify candidate branch linkage and strictly heavier cumulative work
        proofcash_core::select_heavier_branch(
            current_tip,
            fork_height,
            &active_branch,
            &candidate_headers,
        )?;

        // 4. Pre-validate every candidate header BEFORE mutating local state
        let retain_len = (fork_height + 1) as usize;
        if retain_len > self.headers.len() {
            return Err(ReorgError::InvalidForkPoint {
                fork_point: fork_height,
                candidate_tip: candidate_headers.last().map(|h| h.height).unwrap_or(0),
            });
        }
        let mut simulated_chain = self.headers[..retain_len].to_vec();
        for cand in &candidate_headers {
            if validate_block_header_consensus(&simulated_chain, cand, local_now_secs).is_err() {
                return Err(ReorgError::InvalidCandidateHeader {
                    height: cand.height,
                });
            }
            simulated_chain.push(cand.clone());
        }

        // 5. Atomically roll back orphaned state (MMR, nullifiers, Bloom, tx_index, supply, roots)
        self.rollback_to_height(fork_height);

        // 6. Replay candidate branch headers and optional block payloads cleanly
        for (idx, h) in candidate_headers.into_iter().enumerate() {
            let block_height = h.height;
            if let Some((commits, nulls, txs)) = candidate_block_payloads.get(idx) {
                self.commit_block(h, commits, nulls);
                self.record_block_transactions(block_height, txs);
            } else {
                self.commit_block(h, &[], &[]);
            }
        }

        Ok(self.tip_height())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proofcash_core::difficulty::next_difficulty_target;
    use proofcash_crypto::{blake3_digest, blake3_hash::verify_difficulty};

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
        assert!(db.is_known_state_root(&db.state_root()));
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
    fn test_state_db_persistence_roundtrip_and_corrupt_backup() {
        let mut db = StateDatabase::new();
        db.mmr.append([0x42; 32]);
        let temp_file = std::env::temp_dir().join(format!("proofcash_state_test_{}.bin", std::process::id()));
        db.persist(&temp_file).expect("persist should succeed");
        let reloaded = StateDatabase::load_or_create(&temp_file);
        assert_eq!(reloaded.tip_height(), db.tip_height());
        assert_eq!(reloaded.state_root(), db.state_root());

        // Write corrupt bytes and verify load_or_create preserves backup instead of silently erasing
        fs::write(&temp_file, b"CORRUPT_GARBAGE_BYTES").unwrap();
        let fresh = StateDatabase::load_or_create(&temp_file);
        assert_eq!(fresh.tip_height(), 0);
        assert!(!temp_file.exists());
        let parent = temp_file.parent().unwrap();
        let has_backup = fs::read_dir(parent)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(&format!("proofcash_state_test_{}.bin.corrupt.", std::process::id()))
            });
        assert!(has_backup, "Corrupt state.bin must be preserved with .corrupt.<ts> backup");
        for e in fs::read_dir(parent).unwrap().filter_map(|e| e.ok()) {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with(&format!("proofcash_state_test_{}.bin", std::process::id())) {
                let _ = fs::remove_file(e.path());
            }
        }
    }

    #[test]
    fn test_reorg_rejects_invalid_candidate_and_rolls_back_mmr_and_nullifiers() {
        let mut db = StateDatabase::new();
        let c_orphan = [0x12; 32];
        let n_orphan = [0x34; 32];
        let orphan_tx = Transaction {
            nullifiers: vec![n_orphan],
            outputs: vec![],
            commutative_deltas: vec![],
            public_fee: 10,
            zk_proof: vec![9; 8],
        };
        let orphan_txid = orphan_tx.txid();
        let genesis = db.headers[0].clone();
        let h1_orphan = BlockHeader {
            height: 1,
            prev_block_hash: genesis.block_hash(),
            state_root: [0x11; 32],
            nullifier_root: [0; 32],
            recursive_proof: vec![0x01; 64],
            target: [0xFF; 32],
            nonce: 0,
            timestamp: genesis.timestamp + 600,
            reservoir_payout: 500,
        };
        let mut h1_work = h1_orphan.clone();
        h1_work.target = next_difficulty_target(&db.headers);
        db.commit_block(h1_orphan, &[c_orphan], &[n_orphan]);
        db.record_block_transactions(1, &[orphan_tx]);
        let orphan_root = db.state_root();
        assert!(db.is_nullifier_spent(&n_orphan));
        assert!(db.get_transaction(&orphan_txid).is_some());
        assert!(db.is_known_state_root(&orphan_root));

        // 1. Invalid candidate header (bad PoW / wrong target) must be rejected WITHOUT mutating state!
        let bad_cand = BlockHeader {
            height: 1,
            prev_block_hash: genesis.block_hash(),
            state_root: [0x77; 32],
            nullifier_root: [0; 32],
            recursive_proof: vec![0x02; 64],
            target: [0x01; 32],
            nonce: 0,
            timestamp: genesis.timestamp + 600,
            reservoir_payout: 0,
        };
        assert_eq!(
            db.reorganize_chain_at_time(0, vec![bad_cand], vec![], genesis.timestamp + 1200),
            Err(ReorgError::InvalidCandidateHeader { height: 1 })
        );
        assert!(db.is_nullifier_spent(&n_orphan));

        // 2. Rollback helper restores MMR, nullifiers, Bloom, tx_index, supply, and removes orphaned root
        db.rollback_to_height(0);
        assert_eq!(db.tip_height(), 0);
        assert_eq!(db.mmr.leaf_count, 0);
        assert!(!db.is_nullifier_spent(&n_orphan));
        assert!(db.get_transaction(&orphan_txid).is_none());
        assert_eq!(db.total_emitted_pj, 0);
        assert!(!db.is_known_state_root(&orphan_root));
        assert!(db.is_known_state_root(&GENESIS_STATE_ROOT));

        // Also keep `verify_difficulty` / `blake3_digest` import check quiet in tests
        let _ = verify_difficulty(&blake3_digest(b"x"), &[0xFF; 32]);
        h1_work.nonce = 0;
    }

    #[test]
    fn test_channel_state_and_reorg_rollback() {
        use proofcash_core::{
            treasury::chain_id_for_network, ChannelClose, ChannelOpen, ChannelStatus,
            DEFAULT_CHANNEL_DISPUTE_BLOCKS,
        };
        use proofcash_crypto::BabyJubjubKeypair;

        let mut db = StateDatabase::new();
        let payer = BabyJubjubKeypair::generate_deterministic(b"db_chan_payer");
        let payee = BabyJubjubKeypair::generate_deterministic(b"db_chan_payee");
        let cid = chain_id_for_network("testnet");
        let ch_id = [0x88u8; 32];

        // Commit Block 1: open channel
        let g = db.headers[0].clone();
        let h1 = BlockHeader {
            height: 1,
            prev_block_hash: g.block_hash(),
            state_root: [0x11; 32],
            nullifier_root: [0; 32],
            recursive_proof: vec![0x01; 32],
            target: [0xFF; 32],
            nonce: 0,
            timestamp: g.timestamp + 600,
            reservoir_payout: 0,
        };
        db.commit_block(h1.clone(), &[], &[]);
        let mut open = ChannelOpen {
            channel_id: ch_id,
            chain_id: cid,
            payer_pubkey: payer.public_point,
            payee_pubkey: payee.public_point,
            deposit_pj: 10_000,
            dispute_window_blocks: DEFAULT_CHANNEL_DISPUTE_BLOCKS,
            expiry_height: 500,
            payer_signature: [0u8; 64],
        };
        open.payer_signature = payer.sign_message(&open.signing_digest());
        db.apply_channel_action_for_latest_block(&ChannelAction::Open(open), "testnet")
            .unwrap();
        assert_eq!(db.get_channel(&ch_id).unwrap().status, ChannelStatus::Open);

        // Commit Block 2: cooperative close
        let h2 = BlockHeader {
            height: 2,
            prev_block_hash: h1.block_hash(),
            state_root: [0x22; 32],
            nullifier_root: [0; 32],
            recursive_proof: vec![0x02; 32],
            target: [0xFF; 32],
            nonce: 0,
            timestamp: h1.timestamp + 600,
            reservoir_payout: 0,
        };
        db.commit_block(h2, &[], &[]);
        let mut close = ChannelClose {
            channel_id: ch_id,
            chain_id: cid,
            payee_amount_pj: 3_000,
            payer_refund_pj: 7_000,
            seq: 2,
            payer_signature: [0u8; 64],
            payee_signature: [0u8; 64],
        };
        let d = close.signing_digest();
        close.payer_signature = payer.sign_message(&d);
        close.payee_signature = payee.sign_message(&d);
        db.apply_channel_action_for_latest_block(&ChannelAction::Close(close), "testnet")
            .unwrap();
        assert!(matches!(
            db.get_channel(&ch_id).unwrap().status,
            ChannelStatus::Closed { .. }
        ));

        // Rollback to height 1: channel MUST revert to Open!
        db.rollback_to_height(1);
        assert_eq!(db.get_channel(&ch_id).unwrap().status, ChannelStatus::Open);

        // Rollback to height 0: channel MUST disappear completely!
        db.rollback_to_height(0);
        assert!(db.get_channel(&ch_id).is_none());
    }

    #[test]
    fn test_versioned_state_db_v2_block_miners_and_legacy_v1_migration() {
        let mut db = StateDatabase::new();
        let g = db.headers[0].clone();
        let h1 = BlockHeader {
            height: 1,
            prev_block_hash: g.block_hash(),
            state_root: [0x55; 32],
            nullifier_root: [0; 32],
            recursive_proof: vec![0x01; 16],
            target: [0xFF; 32],
            nonce: 42,
            timestamp: g.timestamp + 600,
            reservoir_payout: 0,
        };
        let miner = [0xA7; 32];
        db.commit_block(h1.clone(), &[], &[]);
        db.record_block_miner(1, miner);

        let path = std::env::temp_dir().join(format!("proofcash_state_v2_{}.bin", std::process::id()));
        db.persist(&path).expect("v2 persist should succeed");
        let raw = fs::read(&path).unwrap();
        assert!(raw.starts_with(STATE_DB_MAGIC_V2));

        let reloaded = StateDatabase::load_or_create(&path);
        assert_eq!(reloaded.get_block_miner(1), Some(miner));

        // Simulate legacy v1 file (no magic header, no block_miners field) -> migrates seamlessly
        #[derive(Serialize)]
        struct LegacyOut<'a> {
            headers: &'a [BlockHeader],
            mmr: &'a MerkleMountainRange,
            bloom: &'a NullifierBloomFilter,
            spent_nullifiers: &'a HashSet<[u8; 32]>,
            historical_state_roots: &'a HashSet<[u8; 32]>,
            total_emitted_pj: u128,
            undo_log: &'a [BlockUndo],
            channels: &'a HashMap<[u8; 32], ChannelState>,
            block_txs: &'a HashMap<u64, Vec<Transaction>>,
            tx_index: &'a HashMap<[u8; 32], (u64, Transaction)>,
        }
        let legacy_bytes = bincode::serialize(&LegacyOut {
            headers: &db.headers,
            mmr: &db.mmr,
            bloom: &db.bloom,
            spent_nullifiers: &db.spent_nullifiers,
            historical_state_roots: &db.historical_state_roots,
            total_emitted_pj: db.total_emitted_pj,
            undo_log: &db.undo_log,
            channels: &db.channels,
            block_txs: &db.block_txs,
            tx_index: &db.tx_index,
        })
        .unwrap();
        fs::write(&path, &legacy_bytes).unwrap();
        let migrated = StateDatabase::load_or_create(&path);
        assert_eq!(migrated.tip_height(), 1);
        assert_eq!(migrated.get_block_miner(1), None);

        // Rollback removes block_miners entry cleanly
        db.rollback_to_height(0);
        assert_eq!(db.get_block_miner(1), None);
        let _ = fs::remove_file(&path);
    }
}
