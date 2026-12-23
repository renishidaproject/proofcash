//! Plonky3 Recursive Block State Transition STARK Prover & Verifier
//!
//! Proves the inductive Poseidon2 state-transition hash chain:
//! `Poseidon2(Poseidon2(parent_state_root, parent_proof_hash), current_state_root)`
//! inside a 2-row `p3_uni_stark` AIR over Goldilocks + `BinomialExtensionField<Goldilocks, 2>`
//! with Blake3 Merkle commitments and `P3_LOG_BLOWUP = 3`, `P3_NUM_QUERIES = 28`, `P3_POW_BITS = 16`
//! (**100 bits** conjectured ethSTARK soundness / **58 bits** provable Johnson-bound soundness).

use crate::recursive::p3_backend::{
    build_block_config, eval_poseidon2_perm_row, fill_poseidon2_perm_row, to_p3, BlockP3Config,
    Val, POSEIDON2_PERM_COLS,
};
use p3_air::{Air, AirBuilder, AirBuilderWithPublicValues, BaseAir};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_uni_stark::{prove, verify, Proof};
use proofcash_crypto::poseidon2::{
    goldilocks_hash_initial_state, limbs4_to_bytes32, pack_32_bytes_injective,
    poseidon2_permute_12,
};
use proofcash_crypto::GoldilocksField;
use serde::{Deserialize, Serialize};

const BLOCK_DOMAIN_TAG: &[u8] = b"ProofCash_P3_Block_v3";
const BLOCK_ROWS: usize = 2;
const CAP_MSG_TAG: u64 = 0x504F_5332_4D4D_5233;

/// Serializable Plonky3 STARK proof wrapper preserving `Clone, Debug, PartialEq, Eq` ergonomics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecursiveProofPayload {
    pub p3_proof_bytes: Vec<u8>,
}

/// 2-row Plonky3 AIR proving two chained 12-wide Poseidon2 permutations with hardcoded round constants.
/// Public values layout (23 Goldilocks elements):
/// - `0..5`: `pack_32_bytes_injective(parent_state_root)`
/// - `5..10`: `pack_32_bytes_injective(parent_proof_hash)`
/// - `10..15`: `pack_32_bytes_injective(current_state_root)`
/// - `15..19`: `expected_folded` (`Poseidon2(parent_root, parent_proof)[0..4]`)
/// - `19..23`: `expected_binding` (`Poseidon2(folded, current_root)[0..4]`)
/// Note: Row 1's left input (`pack_32_bytes_injective(limbs4_to_bytes32(expected_folded))`) is also
/// supplied deterministically in `pis[23..28]` (verified in Rust before calling `verify`).
pub struct BlockStateP3Air;

impl<F> BaseAir<F> for BlockStateP3Air {
    fn width(&self) -> usize {
        POSEIDON2_PERM_COLS
    }
}

impl<AB: AirBuilderWithPublicValues> Air<AB> for BlockStateP3Air {
    fn eval(&self, builder: &mut AB) {
        let pis = builder.public_values();
        let parent_state: [AB::Expr; 5] = core::array::from_fn(|i| pis[i].into());
        let parent_proof: [AB::Expr; 5] = core::array::from_fn(|i| pis[5 + i].into());
        let curr_state: [AB::Expr; 5] = core::array::from_fn(|i| pis[10 + i].into());
        let expected_folded: [AB::Expr; 4] = core::array::from_fn(|i| pis[15 + i].into());
        let expected_binding: [AB::Expr; 4] = core::array::from_fn(|i| pis[19 + i].into());
        let folded_packed: [AB::Expr; 5] = core::array::from_fn(|i| pis[23 + i].into());

        let main = builder.main();
        let local = main.row_slice(0).expect("trace non-empty");
        let perm_out = eval_poseidon2_perm_row(builder, &local);

        let cap0 = AB::F::from_u64(CAP_MSG_TAG);
        let cap1 = AB::F::from_u64(64);

        // Row 0: inputs == (parent_state, parent_proof, cap), output[0..4] == expected_folded
        {
            let mut first = builder.when_first_row();
            for j in 0..5 {
                first.assert_eq(local[j], parent_state[j].clone());
                first.assert_eq(local[5 + j], parent_proof[j].clone());
            }
            first.assert_eq(local[10], cap0);
            first.assert_eq(local[11], cap1);
            for j in 0..4 {
                first.assert_eq(perm_out[j].clone(), expected_folded[j].clone());
            }
        }

        // Row 1 (last row): inputs == (folded_packed, curr_state, cap), output[0..4] == expected_binding
        {
            let mut last = builder.when_last_row();
            for j in 0..5 {
                last.assert_eq(local[j], folded_packed[j].clone());
                last.assert_eq(local[5 + j], curr_state[j].clone());
            }
            last.assert_eq(local[10], cap0);
            last.assert_eq(local[11], cap1);
            for j in 0..4 {
                last.assert_eq(perm_out[j].clone(), expected_binding[j].clone());
            }
        }
    }
}

fn block_public_values(
    current_state_root: &[u8; 32],
    parent_state_root: &[u8; 32],
    parent_proof_hash: &[u8; 32],
) -> ([u8; 32], [GoldilocksField; 4], [GoldilocksField; 4], Vec<Val>) {
    let s0 = goldilocks_hash_initial_state(parent_state_root, parent_proof_hash);
    let mut perm0 = s0;
    poseidon2_permute_12(&mut perm0);
    let folded_fields = [perm0[0], perm0[1], perm0[2], perm0[3]];
    let folded_bytes = limbs4_to_bytes32(&folded_fields);

    let s1 = goldilocks_hash_initial_state(&folded_bytes, current_state_root);
    let mut perm1 = s1;
    poseidon2_permute_12(&mut perm1);
    let binding_fields = [perm1[0], perm1[1], perm1[2], perm1[3]];
    let binding_bytes = limbs4_to_bytes32(&binding_fields);

    let mut pis = Vec::with_capacity(28);
    for l in pack_32_bytes_injective(parent_state_root) {
        pis.push(to_p3(l));
    }
    for l in pack_32_bytes_injective(parent_proof_hash) {
        pis.push(to_p3(l));
    }
    for l in pack_32_bytes_injective(current_state_root) {
        pis.push(to_p3(l));
    }
    for l in folded_fields {
        pis.push(to_p3(l));
    }
    for l in binding_fields {
        pis.push(to_p3(l));
    }
    for l in pack_32_bytes_injective(&folded_bytes) {
        pis.push(to_p3(l));
    }
    (binding_bytes, folded_fields, binding_fields, pis)
}

pub struct RecursiveFriProver;

impl RecursiveFriProver {
    /// Generates a Plonky3 Goldilocks+Ext2 STARK proof attesting to the inductive Poseidon2
    /// state-transition hash chain `Poseidon2(Poseidon2(parent_root, parent_proof), current_root)`.
    pub fn prove_inductive_step(
        current_state_root: &[u8; 32],
        parent_state_root: &[u8; 32],
        parent_proof_hash: &[u8; 32],
    ) -> RecursiveProofPayload {
        let (_binding_bytes, folded_fields, _binding_fields, pis) =
            block_public_values(current_state_root, parent_state_root, parent_proof_hash);

        let mut values = vec![Val::ZERO; BLOCK_ROWS * POSEIDON2_PERM_COLS];
        let s0 = goldilocks_hash_initial_state(parent_state_root, parent_proof_hash);
        let _ = fill_poseidon2_perm_row(&mut values[0..POSEIDON2_PERM_COLS], s0);
        let folded_bytes = limbs4_to_bytes32(&folded_fields);
        let s1 = goldilocks_hash_initial_state(&folded_bytes, current_state_root);
        let _ = fill_poseidon2_perm_row(
            &mut values[POSEIDON2_PERM_COLS..2 * POSEIDON2_PERM_COLS],
            s1,
        );

        let trace = RowMajorMatrix::new(values, POSEIDON2_PERM_COLS);
        let config = build_block_config(BLOCK_DOMAIN_TAG);
        let proof: Proof<BlockP3Config> = prove(&config, &BlockStateP3Air, trace, &pis);
        let p3_proof_bytes = bincode::serialize(&proof).expect("serialize Plonky3 block proof");
        RecursiveProofPayload { p3_proof_bytes }
    }
}

pub struct RecursiveFriVerifier;

impl RecursiveFriVerifier {
    /// Target O(1) proof payload budget (~64 KB for 100-bit Plonky3 block STARK)
    pub const TARGET_PROOF_SIZE_BYTES: usize = 64_000;
    /// Maximum allowed O(1) proof size (raised to accommodate 100-bit Plonky3 FRI openings)
    pub const MAX_PROOF_SIZE_BYTES: usize = 192_000;

    /// Verifies a Plonky3 block state-transition STARK proof.
    pub fn verify_inductive_step(
        current_state_root: &[u8; 32],
        parent_state_root: &[u8; 32],
        parent_proof_hash: &[u8; 32],
        proof_payload: &RecursiveProofPayload,
    ) -> bool {
        let serialized_len = bincode::serialize(proof_payload).map(|b| b.len()).unwrap_or(0);
        if serialized_len == 0 || serialized_len > Self::MAX_PROOF_SIZE_BYTES {
            return false;
        }
        let (binding_bytes, _folded, _binding, pis) =
            block_public_values(current_state_root, parent_state_root, parent_proof_hash);
        if binding_bytes == [0u8; 32] {
            return false;
        }
        let raw = &proof_payload.p3_proof_bytes;
        // Guard against `p3-uni-stark` 0.3.0 unchecked `1 << degree_bits` shift panic on malformed bytes.
        // In bincode, `Proof.degree_bits: usize` is the exact trailing 8-byte little-endian u64 (1 for 2 rows).
        if raw.len() < 8 {
            return false;
        }
        let degree_bits_tail = u64::from_le_bytes(raw[raw.len() - 8..].try_into().unwrap());
        if degree_bits_tail != 1 {
            return false;
        }
        let Ok(proof) = bincode::deserialize::<Proof<BlockP3Config>>(raw) else {
            return false;
        };
        let config = build_block_config(BLOCK_DOMAIN_TAG);
        verify(&config, &BlockStateP3Air, &proof, &pis).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_recursive_fri_verifier() {
        let curr_root = [0x11u8; 32];
        let parent_root = [0x22u8; 32];
        let parent_proof = [0x33u8; 32];

        let t0 = std::time::Instant::now();
        let payload =
            RecursiveFriProver::prove_inductive_step(&curr_root, &parent_root, &parent_proof);
        let prove_ms = t0.elapsed().as_millis();
        let serialized_len = bincode::serialize(&payload).unwrap().len();
        eprintln!(
            "Plonky3 Block STARK: size={} bytes ({:.2} KB), prove={} ms",
            serialized_len,
            (serialized_len as f64) / 1024.0,
            prove_ms
        );
        assert!(serialized_len <= RecursiveFriVerifier::MAX_PROOF_SIZE_BYTES);

        let t1 = std::time::Instant::now();
        assert!(RecursiveFriVerifier::verify_inductive_step(
            &curr_root,
            &parent_root,
            &parent_proof,
            &payload
        ));
        eprintln!("Plonky3 Block STARK verify: {} ms", t1.elapsed().as_millis());

        // Flip a byte inside the Plonky3 proof -> must fail verification
        let mut forged = payload.clone();
        let last = forged.p3_proof_bytes.len() - 1;
        forged.p3_proof_bytes[last] ^= 1;
        assert!(!RecursiveFriVerifier::verify_inductive_step(
            &curr_root,
            &parent_root,
            &parent_proof,
            &forged
        ));

        // Flip an early commitment byte -> must fail verification
        let mut forged_com = payload.clone();
        forged_com.p3_proof_bytes[0] ^= 1;
        assert!(!RecursiveFriVerifier::verify_inductive_step(
            &curr_root,
            &parent_root,
            &parent_proof,
            &forged_com
        ));

        // Flip a byte inside the FRI opening body (preserving degree_bits) -> must fail verification
        let mut forged_mid = payload.clone();
        let mid = forged_mid.p3_proof_bytes.len() / 2;
        forged_mid.p3_proof_bytes[mid] ^= 1;
        assert!(!RecursiveFriVerifier::verify_inductive_step(
            &curr_root,
            &parent_root,
            &parent_proof,
            &forged_mid
        ));

        // Wrong state root -> must fail verification
        assert!(!RecursiveFriVerifier::verify_inductive_step(
            &[0x99u8; 32],
            &parent_root,
            &parent_proof,
            &payload
        ));
    }
}
