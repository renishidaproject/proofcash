//! JSON-RPC and CLI Interface for ProofCash
//!
//! Exposes administrative queries, transaction broadcast endpoints,
//! and institutional exchange-grade confirmation/security metrics.

use crate::mempool::Mempool;
use crate::miner::PoSWMiner;
use proofcash_core::{Transaction, EPOCH_LENGTH_BLOCKS, MAX_REORG_DEPTH};
use proofcash_storage::StateDatabase;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BlockchainInfo {
    pub chain: String,
    pub blocks: u64,
    pub state_root: String,
    pub reservoir_balance: u128,
    pub total_burned: u128,
    pub proof_size_kb: f64,
}

/// Confirmation and finality information for exchange deposit tracking
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ConfirmationInfo {
    pub tx_hash: String,
    pub confirmations: u64,
    pub status: String,
    pub finalized: bool,
    pub blocks_to_finality: u64,
    pub block_height: u64,
    pub tip_height: u64,
}

/// Real-time network security, hashrate, and re-org metrics for institutional audits
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NetworkSecurityStatus {
    pub chain: String,
    pub tip_height: u64,
    pub tip_hash: String,
    pub max_reorg_depth: u64,
    pub finality_threshold: u64,
    pub epoch_length_blocks: u64,
    pub estimated_network_hashrate_th: Option<f64>,
    pub current_difficulty: String,
    pub orphan_rate_24h: Option<f64>,
    pub longest_reorg_7d: Option<u64>,
    pub is_epoch_checkpoint: bool,
}

pub struct NodeRpcHandler;

impl NodeRpcHandler {
    /// Handler for `getblockchaininfo` RPC call
    pub fn get_blockchain_info(db: &StateDatabase, miner: &PoSWMiner) -> BlockchainInfo {
        let actual_proof_kb = db
            .headers
            .last()
            .map(|h| (h.recursive_proof.len() as f64) / 1024.0)
            .unwrap_or(0.0);
        BlockchainInfo {
            chain: "mainnet".to_string(),
            blocks: db.tip_height(),
            state_root: hex::encode(db.state_root()),
            reservoir_balance: miner.reservoir.balance,
            total_burned: miner.reservoir.total_burned,
            proof_size_kb: actual_proof_kb,
        }
    }

    /// Handler for `pcash_getConfirmations` exchange deposit tracking RPC call
    pub fn get_confirmations(
        db: &StateDatabase,
        tx_hash: &str,
        tx_block_height: u64,
    ) -> ConfirmationInfo {
        let tip = db.tip_height();
        let confirmations = if tip >= tx_block_height {
            tip - tx_block_height + 1
        } else {
            0
        };

        let finalized = confirmations >= MAX_REORG_DEPTH;
        let blocks_to_finality = if finalized {
            0
        } else {
            MAX_REORG_DEPTH.saturating_sub(confirmations)
        };

        let status = if finalized {
            "FINALIZED".to_string()
        } else if confirmations > 0 {
            "CONFIRMING".to_string()
        } else {
            "UNCONFIRMED".to_string()
        };

        ConfirmationInfo {
            tx_hash: tx_hash.to_string(),
            confirmations,
            status,
            finalized,
            blocks_to_finality,
            block_height: tx_block_height,
            tip_height: tip,
        }
    }

    /// Handler for `pcash_getNetworkSecurityStatus` exchange risk monitoring RPC call
    pub fn get_network_security_status(
        db: &StateDatabase,
        _miner: &PoSWMiner,
    ) -> NetworkSecurityStatus {
        let tip = db.tip_height();
        let tip_hash = hex::encode(db.tip_hash());
        let is_epoch = proofcash_core::is_epoch_checkpoint(tip);

        NetworkSecurityStatus {
            chain: "mainnet".to_string(),
            tip_height: tip,
            tip_hash,
            max_reorg_depth: MAX_REORG_DEPTH,
            finality_threshold: MAX_REORG_DEPTH,
            epoch_length_blocks: EPOCH_LENGTH_BLOCKS,
            estimated_network_hashrate_th: None, // Not measured by this node
            current_difficulty: format!(
                "0x{}",
                hex::encode(proofcash_core::next_difficulty_target(&db.headers))
            ),
            orphan_rate_24h: None, // Not measured by this node
            longest_reorg_7d: None, // Not measured by this node
            is_epoch_checkpoint: is_epoch,
        }
    }

    /// Handler for `sendrawtransaction` RPC call
    pub fn send_raw_transaction(
        mempool: &mut Mempool,
        db: &StateDatabase,
        tx: Transaction,
    ) -> Result<String, &'static str> {
        let txid = mempool.insert(tx, db)?;
        Ok(hex::encode(txid))
    }

    /// Handler for `generate_blocks` / `mine` RPC call
    pub fn mine_blocks(
        miner: &mut PoSWMiner,
        db: &mut StateDatabase,
        mempool: &mut Mempool,
        count: usize,
    ) -> Vec<String> {
        let mut block_hashes = Vec::new();
        for _ in 0..count {
            let txs = mempool.drain_batch(500);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let header = miner.mine_next_consensus_block(db, &txs, now);
            block_hashes.push(hex::encode(header.block_hash()));
        }
        block_hashes
    }
}

// Minimal hex encoding helper
mod hex {
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        bytes
            .as_ref()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect()
        }
}
