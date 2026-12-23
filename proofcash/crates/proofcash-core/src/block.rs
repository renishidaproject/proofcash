use crate::output::PicoJoules;
use proofcash_crypto::blake3_digest;
use serde::{Deserialize, Serialize};

/// The immutable Genesis Headline timestamping the origin of ProofCash
pub const GENESIS_HEADLINE: &str =
    "Financial Times 09/Oct/2026 Sovereign debt surpasses $100T as autonomous AI compute drains global power grids";

/// Genesis Timestamp: October 9, 2026 00:00:00 UTC
pub const GENESIS_TIMESTAMP: u64 = 1791540000;

/// The winning Blake3 PoSW v2 thermodynamic nonce discovered for Block 0
pub const GENESIS_NONCE: u64 = 219577;

/// The canonical Genesis Block hash (PoSW v2 + Plonky3 100-bit Goldilocks STARK base proof)
pub const GENESIS_BLOCK_HASH: [u8; 32] = [
    0x18, 0xd9, 0xf3, 0x53, 0xbf, 0x51, 0x13, 0xfd,
    0xa1, 0x01, 0x94, 0xba, 0x72, 0x6c, 0x82, 0xf5,
    0xf8, 0x04, 0x52, 0xad, 0x78, 0x89, 0x4d, 0xe1,
    0x7a, 0xc9, 0x40, 0x2f, 0xeb, 0x90, 0x3c, 0x39,
];

/// Deterministic serialized Plonky3 Goldilocks+Ext2 STARK base-induction proof bytes (51,258 bytes, 50.06 KB)
/// generated reproducibly via `cargo run -p proofcash-circuits --example seal_genesis`.
pub const GENESIS_RECURSIVE_PROOF: &[u8] = include_bytes!("genesis_proof.bin");

/// The state accumulator Merkle Mountain Range root at Genesis
pub const GENESIS_STATE_ROOT: [u8; 32] = [
    0x9d, 0x24, 0xdb, 0x85, 0x29, 0xdb, 0x13, 0xd5,
    0x85, 0x49, 0x34, 0x6b, 0x8e, 0xc1, 0xa4, 0xe8,
    0xd2, 0x3c, 0xe7, 0x13, 0x03, 0x89, 0xe3, 0xe9,
    0xb7, 0x0f, 0xe2, 0x58, 0x63, 0xb9, 0xa4, 0x6c,
];

/// Initial PoSW difficulty target: 18+ leading zero bits
pub const GENESIS_TARGET: [u8; 32] = [
    0x00, 0x00, 0x3f, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// The succinct block header of ProofCash
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub height: u64,
    pub prev_block_hash: [u8; 32],
    /// Merkle Mountain Range (MMR) state accumulator root
    pub state_root: [u8; 32],
    /// Nullifier root of all spent coins up to this block
    pub nullifier_root: [u8; 32],
    /// O(1) Recursive STARK proof (~43.2 KB) verifying the entire chain from genesis
    pub recursive_proof: Vec<u8>,
    /// Thermodynamic difficulty target
    pub target: [u8; 32],
    /// Mining search puzzle nonce
    pub nonce: u64,
    pub timestamp: u64,
    /// Payout emitted by the PID-damped Fee Reservoir
    pub reservoir_payout: PicoJoules,
}

impl BlockHeader {
    /// Constructs the sealed, immutable Genesis Block 0
    pub fn genesis() -> Self {
        Self {
            height: 0,
            prev_block_hash: [0u8; 32],
            state_root: GENESIS_STATE_ROOT,
            nullifier_root: [0u8; 32],
            recursive_proof: GENESIS_RECURSIVE_PROOF.to_vec(),
            target: GENESIS_TARGET,
            nonce: GENESIS_NONCE,
            timestamp: GENESIS_TIMESTAMP,
            reservoir_payout: 0,
        }
    }

    /// Computes the block identification hash
    pub fn block_hash(&self) -> [u8; 32] {
        let serialized = bincode::serialize(self).unwrap_or_default();
        blake3_digest(&serialized)
    }

    /// Computes header-committing PoSW v2 digest bound to every consensus header field
    pub fn pow_hash(&self, parent_proof_hash: &[u8; 32]) -> [u8; 32] {
        let proof_digest = blake3_digest(&self.recursive_proof);
        proofcash_crypto::header_pow_hash(
            self.height,
            &self.prev_block_hash,
            &self.state_root,
            &self.nullifier_root,
            &proof_digest,
            &self.target,
            self.timestamp,
            self.reservoir_payout,
            parent_proof_hash,
            self.nonce,
        )
    }

    /// Verifies that the recursive proof payload matches O(1) succinct limits (< 64 KB)
    pub fn is_proof_size_bounded(&self) -> bool {
        self.recursive_proof.len() <= 65_536
    }
}
