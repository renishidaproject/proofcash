//! # ProofCash Cryptographic Primitives
//!
//! Provides fundamental hash functions, field operations, and curve abstractions
//! tailored for succinct, zero-knowledge verification and enclave passkey integration.

pub mod blake3_hash;
pub mod curves;
pub mod hash_sig;
pub mod poseidon2;

pub use blake3_hash::blake3_digest;
pub use curves::{
    address_prefix_for_network, validate_network_address, BabyJubjubKeypair,
    DelegationCertificate, SessionVerifier, MAINNET_NETWORK_ID, TESTNET_NETWORK_ID,
};
pub use hash_sig::{
    compute_spend_commit_hash, extract_wots_digits, HashAuthKeypair, WotsSignature,
};
pub use poseidon2::{
    goldilocks_hash, poseidon2_permute_12, poseidon2_sponge_fields, GoldilocksField,
};
