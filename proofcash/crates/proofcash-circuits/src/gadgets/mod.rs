//! Core AIR Gadgets for ProofCash STARK Circuits

pub mod babyjubjub_air;
pub mod poseidon2_air;
pub mod range_check;

#[allow(deprecated)]
pub use babyjubjub_air::{
    is_on_babyjubjub_curve, verify_babyjubjub_addition, verify_babyjubjub_schnorr_bytes,
    verify_schnorr_signature,
};
pub use poseidon2_air::{verify_poseidon2_transition, Poseidon2TraceRow};
pub use range_check::{verify_range_64, RangeCheckLimb};
