//! ProofCash Full-Node P2P Gossip, Peer Discovery, and Anti-DoS Banning
//!
//! Upgrades `proofcashd` from header-only sync to real full-block & transaction gossip:
//! - `PROOFCASH_TX_RAW`: real `b64:` binary `Transaction` admitted strictly through `Mempool::insert`
//!   (mandatory witness-committed DEEP-FRI STARK + known L1 MMR root check).
//! - `PROOFCASH_GET_BLOCKS` / `PROOFCASH_BLOCK`: full block header + transaction body validation
//!   (PoSW v2 + PID target + MTP + recursive STARK + per-tx STARK + nullifier uniqueness).
//! - `PROOFCASH_GET_PEERS`: bounded peer discovery (`MAX_PEERS = 128`).
//! - `PeerBook`: misbehavior scoring and temporary banning (`PEER_BAN_DURATION_SECS = 900s`).

use crate::miner::PoSWMiner;
use proofcash_circuits::{ShieldedSpendAir, ZkTransactionProof};
use proofcash_core::{BlockHeader, Transaction};
use proofcash_crypto::blake3_digest;
use proofcash_storage::{StateDatabase, MAX_PICO_JOULES};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const MAX_PEERS: usize = 128;
pub const MAX_BLOCKS_PER_SYNC: usize = 16;
pub const MAX_TXS_PER_BLOCK: usize = 500;
pub const MAX_PEERS_PER_RESPONSE: usize = 32;

pub const PEER_BAN_THRESHOLD: u32 = 100;
pub const PEER_BAN_DURATION_SECS: u64 = 15 * 60;

pub const PENALTY_INVALID_HEADER: u32 = 100;
pub const PENALTY_INVALID_BLOCK: u32 = 100;
pub const PENALTY_INVALID_TX: u32 = 50;
pub const PENALTY_MALFORMED_MSG: u32 = 25;

/// Full block message carrying header, committed transactions, and optional coinbase miner address
/// enabling zero-trust reconstruction of the post-block MMR `state_root`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullBlockMessage {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
    #[serde(default)]
    pub coinbase_miner: Option<[u8; 32]>,
}

/// Bounded peer registry with misbehavior scoring and temporary IP/peer banning.
#[derive(Clone, Debug, Default)]
pub struct PeerBook {
    pub known_peers: HashSet<String>,
    pub scores: HashMap<String, u32>,
    pub banned_until: HashMap<String, u64>,
}

impl PeerBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// Extracts canonical host key (`ip` without ephemeral port) for banning & scoring.
    pub fn peer_key(addr: &str) -> String {
        let trimmed = addr.trim();
        if let Some((host, port)) = trimmed.rsplit_once(':') {
            if port.chars().all(|c| c.is_ascii_digit()) && !host.is_empty() {
                return host.to_string();
            }
        }
        trimmed.to_string()
    }

    /// Returns `true` if `addr` is currently under an active temporary ban.
    pub fn is_banned(&mut self, addr: &str, now_secs: u64) -> bool {
        let key = Self::peer_key(addr);
        if let Some(&until) = self.banned_until.get(&key) {
            if now_secs < until {
                return true;
            }
            // Ban expired: clear ban and reset score
            self.banned_until.remove(&key);
            self.scores.remove(&key);
        }
        false
    }

    /// Records a discovered peer if not banned and within `MAX_PEERS`.
    pub fn record_peer(&mut self, addr: &str, now_secs: u64) -> bool {
        let trimmed = addr.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed == "unknown" {
            return false;
        }
        if self.is_banned(trimmed, now_secs) {
            return false;
        }
        if self.known_peers.contains(trimmed) {
            return true;
        }
        if self.known_peers.len() >= MAX_PEERS {
            return false;
        }
        self.known_peers.insert(trimmed.to_string())
    }

    /// Adds misbehavior `points` to `addr`. Returns `true` if the peer crosses `PEER_BAN_THRESHOLD`
    /// and is newly banned.
    pub fn penalize(&mut self, addr: &str, points: u32, now_secs: u64) -> bool {
        let key = Self::peer_key(addr);
        let score = self.scores.entry(key.clone()).or_insert(0);
        *score = score.saturating_add(points);
        if *score >= PEER_BAN_THRESHOLD {
            self.banned_until
                .insert(key.clone(), now_secs.saturating_add(PEER_BAN_DURATION_SECS));
            self.known_peers.retain(|p| Self::peer_key(p) != key);
            true
        } else {
            false
        }
    }

    /// Returns up to `max_count` non-banned peer addresses for `PROOFCASH_GET_PEERS`.
    pub fn sample_peers(&mut self, max_count: usize, now_secs: u64) -> Vec<String> {
        let limit = max_count.min(MAX_PEERS_PER_RESPONSE);
        let candidates: Vec<String> = self.known_peers.iter().cloned().collect();
        let mut out = Vec::with_capacity(limit);
        for p in candidates {
            if !self.is_banned(&p, now_secs) {
                out.push(p);
                if out.len() >= limit {
                    break;
                }
            }
        }
        out.sort();
        out
    }

    /// Count of currently active banned peers.
    pub fn active_ban_count(&mut self, now_secs: u64) -> usize {
        self.banned_until.retain(|_, &mut until| now_secs < until);
        self.banned_until.len()
    }
}

/// Validates a full block (`header` + `transactions`) strictly before mutating `StateDatabase`.
/// Checks:
/// 1. Parent linkage & recursive DEEP-FRI STARK header proof.
/// 2. Transaction count bound (`<= MAX_TXS_PER_BLOCK`).
/// 3. Every transaction carries a valid DEEP-FRI `ZkTransactionProof` anchored to a known L1 MMR root,
///    matching fee and single nullifier, with zero intra-block or L1 double-spends.
/// 4. Consensus header validation (PoSW v2, integer PID target, MTP, future drift, proof size <= 64 KB).
pub fn validate_and_apply_full_block(
    db: &mut StateDatabase,
    msg: &FullBlockMessage,
    local_now_secs: u64,
) -> Result<(), &'static str> {
    if msg.transactions.len() > MAX_TXS_PER_BLOCK {
        return Err("ERR_BLOCK_TOO_MANY_TXS");
    }
    let Some(prev_hdr) = db.headers.last().cloned() else {
        return Err("ERR_MISSING_GENESIS");
    };
    if msg.header.height != prev_hdr.height + 1 || msg.header.prev_block_hash != prev_hdr.block_hash() {
        return Err("ERR_BAD_BLOCK_LINKAGE");
    }
    if !PoSWMiner::verify_header_recursive_proof(&prev_hdr, &msg.header) {
        return Err("ERR_INVALID_BLOCK_STARK");
    }

    let mut seen_nullifiers: HashSet<[u8; 32]> = HashSet::new();
    let mut all_commitments: Vec<[u8; 32]> = Vec::new();
    let mut all_nullifiers: Vec<[u8; 32]> = Vec::new();

    // Deterministically reconstruct coinbase commitment matching `miner.rs` when `coinbase_miner` is supplied
    let remaining_cap = MAX_PICO_JOULES.saturating_sub(db.total_emitted_pj);
    let base_subsidy = PoSWMiner::calculate_block_subsidy(msg.header.height).min(remaining_cap);
    if msg.header.reservoir_payout > remaining_cap.saturating_sub(base_subsidy) {
        return Err("ERR_BLOCK_SUPPLY_CAP_EXCEEDED");
    }
    let coinbase_val_pj = base_subsidy.saturating_add(msg.header.reservoir_payout);
    if let Some(miner_addr) = msg.coinbase_miner {
        if coinbase_val_pj > 0 {
            let coinbase_blind = blake3_digest(
                &[
                    b"ProofCash_COINBASE_v2".as_slice(),
                    &msg.header.height.to_le_bytes(),
                    &miner_addr,
                ]
                .concat(),
            );
            let coinbase_val_u64 = coinbase_val_pj.min(u64::MAX as u128) as u64;
            all_commitments.push(ShieldedSpendAir::compute_note_commitment(
                coinbase_val_u64,
                &coinbase_blind,
            ));
        }
    }

    for tx in &msg.transactions {
        if !tx.is_structurally_valid() || tx.zk_proof.is_empty() {
            return Err("ERR_INVALID_BLOCK_TX_MISSING_PROOF");
        }
        let Ok(zk) = bincode::deserialize::<ZkTransactionProof>(&tx.zk_proof) else {
            return Err("ERR_INVALID_BLOCK_TX_ENCODING");
        };
        if tx.nullifiers.len() != 1 || tx.nullifiers[0] != zk.public_inputs.nullifier {
            return Err("ERR_INVALID_BLOCK_TX_NULLIFIER");
        }
        if (zk.public_inputs.public_fee as u128) != tx.public_fee {
            return Err("ERR_INVALID_BLOCK_TX_FEE");
        }
        if !db.is_known_state_root(&zk.public_inputs.state_root) {
            return Err("ERR_INVALID_BLOCK_TX_UNKNOWN_ROOT");
        }
        if !tx.outputs.is_empty() && tx.outputs.len() != zk.public_inputs.output_values.len() {
            return Err("ERR_INVALID_BLOCK_TX_OUTPUT_COUNT");
        }
        if !ShieldedSpendAir::verify_transaction_proof(&zk) {
            return Err("ERR_INVALID_BLOCK_TX_STARK");
        }
        let n = tx.nullifiers[0];
        if !seen_nullifiers.insert(n) || db.is_nullifier_spent(&n) {
            return Err("ERR_INVALID_BLOCK_DOUBLE_SPEND");
        }
        all_nullifiers.push(n);
        for out in &tx.outputs {
            all_commitments.push(out.commitment);
        }
    }

    // Zero-trust post-block MMR state root binding check (when coinbase metadata is present or emission is 0)
    if msg.coinbase_miner.is_some() || coinbase_val_pj == 0 {
        let mut projected_mmr = db.mmr.clone();
        for c in &all_commitments {
            projected_mmr.append(*c);
        }
        if projected_mmr.root() != msg.header.state_root {
            return Err("ERR_BLOCK_STATE_ROOT_MISMATCH");
        }
    }

    let blk_height = msg.header.height;
    db.commit_validated_block(msg.header.clone(), &all_commitments, &all_nullifiers, local_now_secs)
        .map_err(|_| "ERR_BLOCK_CONSENSUS_REJECTED")?;
    db.record_block_transactions(blk_height, &msg.transactions);
    if let Some(miner_addr) = msg.coinbase_miner {
        db.record_block_miner(blk_height, miner_addr);
    }
    Ok(())
}

/// Standard base64 encoder for compact wire framing (`b64:`) under 64 KB limits.
pub fn b64_encode_wire(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

/// Standard base64 decoder for compact wire framing (`b64:`).
pub fn b64_decode_wire(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let v0 = val(chunk[0])?;
        let v1 = val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        let v2 = if pad2 { 0 } else { val(chunk[2])? };
        let v3 = if pad3 { 0 } else { val(chunk[3])? };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((n & 0xFF) as u8);
        }
    }
    Some(out)
}
