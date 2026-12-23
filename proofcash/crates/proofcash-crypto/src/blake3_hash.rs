use blake3::Hasher;

/// Computes a standard 256-bit Blake3 digest over arbitrary bytes.
pub fn blake3_digest(data: &[u8]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Legacy v1 PoSW hash helper retained strictly for reference diagnostics.
#[deprecated(note = "PoSW v1 did not bind full header fields; use header_pow_hash")]
pub fn mine_hash(state_root: &[u8; 32], parent_proof_hash: &[u8; 32], nonce: u64) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(b"ProofCash_PoSW_v1");
    hasher.update(state_root);
    hasher.update(parent_proof_hash);
    hasher.update(&nonce.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Header-committing PoSW hash (v2).
///
/// Binds every consensus header field (height, prev_block_hash, state_root,
/// nullifier_root, proof_digest, target, timestamp, reservoir_payout,
/// parent_proof_hash, nonce) so no field can be mutated after nonce search.
#[allow(clippy::too_many_arguments)]
pub fn header_pow_hash(
    height: u64,
    prev_block_hash: &[u8; 32],
    state_root: &[u8; 32],
    nullifier_root: &[u8; 32],
    proof_digest: &[u8; 32],
    target: &[u8; 32],
    timestamp: u64,
    reservoir_payout: u128,
    parent_proof_hash: &[u8; 32],
    nonce: u64,
) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"ProofCash_PoSW_v2");
    h.update(&height.to_le_bytes());
    h.update(prev_block_hash);
    h.update(state_root);
    h.update(nullifier_root);
    h.update(proof_digest);
    h.update(target);
    h.update(&timestamp.to_le_bytes());
    h.update(&reservoir_payout.to_le_bytes());
    h.update(parent_proof_hash);
    h.update(&nonce.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Checks whether a mined hash meets the thermodynamic difficulty target.
/// The hash (interpreted as big-endian integer) must be strictly less than the target.
pub fn verify_difficulty(hash: &[u8; 32], target: &[u8; 32]) -> bool {
    hash < target
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blake3_deterministic() {
        let digest1 = blake3_digest(b"proofcash");
        let digest2 = blake3_digest(b"proofcash");
        assert_eq!(digest1, digest2);
        assert_ne!(digest1, [0u8; 32]);
    }

    #[test]
    fn test_header_pow_v2_sensitivity() {
        let h0 = header_pow_hash(
            1,
            &[1; 32],
            &[2; 32],
            &[3; 32],
            &[4; 32],
            &[0xFF; 32],
            1798729200,
            0,
            &[0x55; 32],
            7,
        );
        let h1 = header_pow_hash(
            1,
            &[1; 32],
            &[2; 32],
            &[3; 32],
            &[4; 32],
            &[0xFF; 32],
            1798729201,
            0,
            &[0x55; 32],
            7,
        );
        assert_ne!(h0, h1);
    }

    #[test]
    fn test_difficulty_check() {
        let target = [
            0x00, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0,
        ];
        let valid_hash = [
            0x00, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0,
        ];
        let invalid_hash = [
            0x01, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0,
        ];
        assert!(verify_difficulty(&valid_hash, &target));
        assert!(!verify_difficulty(&invalid_hash, &target));
    }
}
