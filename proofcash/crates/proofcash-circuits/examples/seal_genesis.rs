//! Reproducible Genesis Block #0 Sealer for ProofCash PoSW v2
//!
//! Generates the deterministic DEEP-FRI STARK base-induction proof for Genesis
//! (`parent_state_root = 0x00..00`, `parent_proof_hash = 0x00..00`, `state_root = GENESIS_STATE_ROOT`),
//! writes `crates/proofcash-core/src/genesis_proof.bin`, mines the canonical PoSW v2 nonce
//! against `GENESIS_TARGET`, and prints the exact constants for `block.rs` and `genesis_block.json`.

use proofcash_circuits::{RecursiveFriProver, RecursiveFriVerifier};
use proofcash_core::block::{
    BlockHeader, GENESIS_HEADLINE, GENESIS_STATE_ROOT, GENESIS_TARGET, GENESIS_TIMESTAMP,
};
use proofcash_crypto::blake3_hash::verify_difficulty;
use std::fs;
use std::path::Path;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn fmt_rust_array(bytes: &[u8; 32]) -> String {
    let mut s = String::new();
    for row in bytes.chunks(8) {
        s.push_str("    ");
        for (i, b) in row.iter().enumerate() {
            if i > 0 {
                s.push(' ');
            }
            s.push_str(&format!("0x{:02x},", b));
        }
        s.push('\n');
    }
    s
}

fn main() {
    let parent_state_root = [0u8; 32];
    let parent_proof_hash = [0u8; 32];

    let stark = RecursiveFriProver::prove_inductive_step(
        &GENESIS_STATE_ROOT,
        &parent_state_root,
        &parent_proof_hash,
    );
    assert!(
        RecursiveFriVerifier::verify_inductive_step(
            &GENESIS_STATE_ROOT,
            &parent_state_root,
            &parent_proof_hash,
            &stark,
        ),
        "Genesis DEEP-FRI STARK proof failed self-verification!"
    );

    let proof_bytes = bincode::serialize(&stark).expect("serialize genesis proof");
    assert!(
        proof_bytes.len() <= RecursiveFriVerifier::MAX_PROOF_SIZE_BYTES,
        "Genesis proof exceeds MAX_PROOF_SIZE_BYTES limit"
    );

    let out_path = Path::new("crates/proofcash-core/src/genesis_proof.bin");
    fs::write(out_path, &proof_bytes).expect("write genesis_proof.bin");

    let mut genesis = BlockHeader {
        height: 0,
        prev_block_hash: [0u8; 32],
        state_root: GENESIS_STATE_ROOT,
        nullifier_root: [0u8; 32],
        recursive_proof: proof_bytes.clone(),
        target: GENESIS_TARGET,
        nonce: 0,
        timestamp: GENESIS_TIMESTAMP,
        reservoir_payout: 0,
    };

    let posw_hash = loop {
        let h = genesis.pow_hash(&parent_proof_hash);
        if verify_difficulty(&h, &GENESIS_TARGET) {
            break h;
        }
        genesis.nonce += 1;
    };

    let block_hash = genesis.block_hash();
    println!("GENESIS_HEADLINE={}", GENESIS_HEADLINE);
    println!("GENESIS_PROOF_LEN={}", proof_bytes.len());
    println!("GENESIS_PROOF_KB={:.2}", (proof_bytes.len() as f64) / 1024.0);
    println!("GENESIS_NONCE={}", genesis.nonce);
    println!("GENESIS_POSW_HASH={}", hex(&posw_hash));
    println!("GENESIS_BLOCK_HASH={}", hex(&block_hash));
    println!("GENESIS_BLOCK_HASH_RUST=\n{}", fmt_rust_array(&block_hash));
    println!(
        "GENESIS_PROOF_SHA256={}",
        hex(&proofcash_crypto::blake3_digest(&proof_bytes))
    );
}
