//! # ProofCash Zero-Knowledge Circuits Engine
//!
//! Implements Plonky3 / Binius STARK Algebraic Intermediate Representation (AIR)
//! for shielded spend verification, two-tier enclave delegation, and recursive FRI folding.

pub mod gadgets;
pub mod recursive;
pub mod spend;

#[allow(deprecated)]
pub use gadgets::{
    is_on_babyjubjub_curve, verify_babyjubjub_addition, verify_babyjubjub_schnorr_bytes,
    verify_poseidon2_transition, verify_range_64, verify_schnorr_signature, Poseidon2TraceRow,
    RangeCheckLimb,
};
pub use recursive::{RecursiveFriProver, RecursiveFriVerifier, RecursiveProofPayload};
pub use spend::{
    DelegationWitness, ShieldedSpendAir, SpendPublicInputs, SpendWitness, TwoTierDelegationAir,
    ZkTransactionProof,
};
