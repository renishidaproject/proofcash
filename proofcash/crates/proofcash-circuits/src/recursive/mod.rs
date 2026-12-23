//! Recursive STARK Folding and Plonky3 FRI Verification

pub mod fri_verifier;
pub mod p3_backend;

pub use fri_verifier::{RecursiveFriProver, RecursiveFriVerifier, RecursiveProofPayload};
pub use p3_backend::{P3_LOG_BLOWUP, P3_NUM_QUERIES, P3_POW_BITS};
