//! Integration tests proving ProofCash PoSW v2 binds EVERY consensus header field
//! and rejects any post-mining mutation of timestamp, target, payout, height, or proof.

use proofcash_core::{
    next_difficulty_target, validate_block_header_consensus, BlockHeader, ConsensusError,
};
use proofcash_crypto::blake3_digest;

fn genesis_chain() -> Vec<BlockHeader> {
    vec![BlockHeader::genesis()]
}

#[test]
fn posw_v2_changes_on_every_header_field_mutation() {
    let genesis = BlockHeader::genesis();
    let parent_proof_hash = blake3_digest(&genesis.recursive_proof);
    let base = BlockHeader {
        height: 1,
        prev_block_hash: genesis.block_hash(),
        state_root: [0x11; 32],
        nullifier_root: [0x22; 32],
        recursive_proof: vec![0x33; 64],
        target: [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        nonce: 42,
        timestamp: 1_798_729_200,
        reservoir_payout: 100,
    };
    let h_base = base.pow_hash(&parent_proof_hash);

    let mut m_ts = base.clone();
    m_ts.timestamp += 1;
    assert_ne!(h_base, m_ts.pow_hash(&parent_proof_hash), "timestamp must be bound to PoSW");

    let mut m_target = base.clone();
    m_target.target[31] ^= 1;
    assert_ne!(h_base, m_target.pow_hash(&parent_proof_hash), "target must be bound to PoSW");

    let mut m_height = base.clone();
    m_height.height += 1;
    assert_ne!(h_base, m_height.pow_hash(&parent_proof_hash), "height must be bound to PoSW");

    let mut m_prev = base.clone();
    m_prev.prev_block_hash[0] ^= 1;
    assert_ne!(h_base, m_prev.pow_hash(&parent_proof_hash), "prev_block_hash must be bound to PoSW");

    let mut m_null = base.clone();
    m_null.nullifier_root[0] ^= 1;
    assert_ne!(h_base, m_null.pow_hash(&parent_proof_hash), "nullifier_root must be bound to PoSW");

    let mut m_payout = base.clone();
    m_payout.reservoir_payout += 1;
    assert_ne!(h_base, m_payout.pow_hash(&parent_proof_hash), "reservoir_payout must be bound to PoSW");

    let mut m_proof = base.clone();
    m_proof.recursive_proof[0] ^= 1;
    assert_ne!(h_base, m_proof.pow_hash(&parent_proof_hash), "recursive_proof must be bound to PoSW");

    let mut m_state = base.clone();
    m_state.state_root[0] ^= 1;
    assert_ne!(h_base, m_state.pow_hash(&parent_proof_hash), "state_root must be bound to PoSW");
}

#[test]
fn consensus_validation_rejects_easy_target_and_insufficient_work() {
    let chain = genesis_chain();
    let genesis = &chain[0];
    let expected_target = next_difficulty_target(&chain);

    // 1. Substituting an easy target `[0xFF; 32]` must fail
    let easy = BlockHeader {
        height: 1,
        prev_block_hash: genesis.block_hash(),
        state_root: [0x11; 32],
        nullifier_root: [0u8; 32],
        recursive_proof: vec![0xAA; 128],
        target: [0xFF; 32],
        nonce: 0,
        timestamp: genesis.timestamp + 600,
        reservoir_payout: 0,
    };
    assert_eq!(
        validate_block_header_consensus(&chain, &easy, genesis.timestamp + 600),
        Err(ConsensusError::InvalidDifficultyTarget)
    );

    // 2. Right target but unsolved nonce must fail InsufficientPoSWWork
    let unsolved = BlockHeader {
        target: expected_target,
        ..easy
    };
    assert_eq!(
        validate_block_header_consensus(&chain, &unsolved, genesis.timestamp + 600),
        Err(ConsensusError::InsufficientPoSWWork)
    );
}
