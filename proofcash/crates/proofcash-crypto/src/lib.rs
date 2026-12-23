//! # ProofCash Cryptographic Primitives
//!
//! Provides fundamental hash functions, field operations, and curve abstractions
//! tailored for succinct, zero-knowledge verification and enclave passkey integration.

pub mod blake3_hash;
pub mod curves;
pub mod hash_sig;
pub mod poseidon2;

pub use blake3_hash::{blake3_digest, header_pow_hash, verify_difficulty};
pub use curves::{
    address_prefix_for_network, validate_network_address, verify_babyjubjub_schnorr,
    verify_p256_der_compressed, BabyJubjubKeypair, BjjFe, BjjPoint, BjjScalar,
    DelegationCertificate, SessionVerifier, MAINNET_NETWORK_ID, TESTNET_NETWORK_ID,
};
pub use hash_sig::{
    compute_spend_commit_hash, extract_wots_digits, HashAuthKeypair, WotsSignature,
};
pub use poseidon2::{
    apply_external_mds_12, apply_internal_mds_12, bytes32_to_limbs4_exact, bytes32_to_limbs4_mod,
    goldilocks_hash, goldilocks_hash_initial_state, goldilocks_hash_node, limbs4_to_bytes32,
    pack_32_bytes_injective, poseidon2_compress_fields, poseidon2_permute_12,
    poseidon2_round_constant, poseidon2_sponge_fields, GoldilocksExt2, GoldilocksField,
    GOLDILOCKS_ORDER, POSEIDON2_INTERNAL_DIAG, POSEIDON2_NODE_TAG, POSEIDON2_ROUNDS_F,
    POSEIDON2_ROUNDS_P, POSEIDON2_TOTAL_ROUNDS, POSEIDON2_WIDTH,
};
