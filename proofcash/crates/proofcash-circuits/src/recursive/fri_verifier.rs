//! Recursive FRI Folding Prover & Verifier (O(1) State Succinctness)
//!
//! Executes and verifies a multi-round Fast Reed-Solomon IOP of Proximity (FRI)
//! over a 32-point Goldilocks multiplicative subgroup (folded 32 -> 16 -> 8 -> 4),
//! checking Fiat-Shamir transcripts, Merkle pair authentication paths, quadratic
//! FRI folding equations, and final low-degree polynomial consistency.

use proofcash_crypto::poseidon2::{goldilocks_hash, poseidon2_sponge_fields, GOLDILOCKS_ORDER};
use proofcash_crypto::GoldilocksField;
use serde::{Deserialize, Serialize};

pub const FRI_DOMAIN_SIZE: usize = 32;
pub const FRI_ROUNDS: usize = 3; // 32 -> 16 -> 8 -> 4
pub const FRI_NUM_QUERIES: usize = 4;

/// A Merkle opening of one sibling pair `(f(x), f(-x))` at a FRI layer
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FriLayerOpening {
    pub pair_index: usize,
    pub eval_pos: u64,
    pub eval_neg: u64,
    pub merkle_path: Vec<[u8; 32]>,
}

/// Complete query opening across all FRI folding rounds
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FriQueryOpening {
    pub initial_pos: usize,
    pub layer_openings: Vec<FriLayerOpening>,
}

/// The succinct O(1) FRI state proof payload
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecursiveProofPayload {
    /// Commitment binding (parent_state_root || parent_proof_hash || current_state_root)
    pub trace_commitments: Vec<[u8; 32]>,
    /// Merkle roots of the 3 folded FRI evaluation layers (sizes 16, 8, 4 pairs)
    pub fri_layer_roots: Vec<[u8; 32]>,
    /// Merkle-authenticated query openings
    pub queries: Vec<FriQueryOpening>,
    /// Final low-degree polynomial coefficients (degree < 4)
    pub final_poly_coeffs: Vec<u64>,
}

#[inline]
fn hash_pair(a: GoldilocksField, b: GoldilocksField) -> [u8; 32] {
    let mut left = [0u8; 32];
    let mut right = [0u8; 32];
    left[0..8].copy_from_slice(&a.0.to_le_bytes());
    right[0..8].copy_from_slice(&b.0.to_le_bytes());
    goldilocks_hash(&left, &right)
}

fn build_merkle_tree(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    let mut levels = Vec::new();
    let mut cur = leaves.to_vec();
    levels.push(cur.clone());
    while cur.len() > 1 {
        let mut next = Vec::with_capacity(cur.len() / 2);
        for i in (0..cur.len()).step_by(2) {
            next.push(goldilocks_hash(&cur[i], &cur[i + 1]));
        }
        cur = next;
        levels.push(cur.clone());
    }
    levels
}

fn open_merkle(levels: &[Vec<[u8; 32]>], mut index: usize) -> Vec<[u8; 32]> {
    let mut path = Vec::with_capacity(levels.len().saturating_sub(1));
    for level in levels.iter().take(levels.len().saturating_sub(1)) {
        let sibling = index ^ 1;
        path.push(level[sibling]);
        index >>= 1;
    }
    path
}

fn verify_merkle(leaf: [u8; 32], mut index: usize, path: &[[u8; 32]], expected_root: &[u8; 32]) -> bool {
    let mut cur = leaf;
    for sib in path {
        cur = if index & 1 == 0 {
            goldilocks_hash(&cur, sib)
        } else {
            goldilocks_hash(sib, &cur)
        };
        index >>= 1;
    }
    &cur == expected_root
}

fn domain_generator(size: usize) -> GoldilocksField {
    let exp = (GOLDILOCKS_ORDER - 1) / (size as u64);
    GoldilocksField::TWO_ADIC_GENERATOR.pow(exp)
}

fn bytes32_to_fields(bytes: &[u8; 32]) -> [GoldilocksField; 4] {
    [
        GoldilocksField::new(u64::from_le_bytes(bytes[0..8].try_into().unwrap())),
        GoldilocksField::new(u64::from_le_bytes(bytes[8..16].try_into().unwrap())),
        GoldilocksField::new(u64::from_le_bytes(bytes[16..24].try_into().unwrap())),
        GoldilocksField::new(u64::from_le_bytes(bytes[24..32].try_into().unwrap())),
    ]
}

fn eval_poly(coeffs: &[u64], x: GoldilocksField) -> GoldilocksField {
    let mut acc = GoldilocksField::ZERO;
    for c in coeffs.iter().rev() {
        acc = acc.mul(x).add(GoldilocksField::new(*c));
    }
    acc
}

fn fold_pair(
    f_pos: GoldilocksField,
    f_neg: GoldilocksField,
    x: GoldilocksField,
    alpha: GoldilocksField,
) -> GoldilocksField {
    let two_inv = GoldilocksField::new(2).inv();
    let f_even = f_pos.add(f_neg).mul(two_inv);
    let f_odd = f_pos.sub(f_neg).mul(two_inv).mul(x.inv());
    f_even.add(alpha.mul(f_odd))
}

fn derive_fiat_shamir_challenge(
    step: usize,
    layer_root: &[u8; 32],
    state_binding: &[u8; 32],
) -> GoldilocksField {
    let mut inputs = Vec::with_capacity(9);
    inputs.push(GoldilocksField::new(step as u64));
    inputs.extend_from_slice(&bytes32_to_fields(layer_root));
    inputs.extend_from_slice(&bytes32_to_fields(state_binding));
    poseidon2_sponge_fields(&inputs)[0]
}

fn derive_query_indices(final_root: &[u8; 32], state_binding: &[u8; 32]) -> Vec<usize> {
    let mut inputs = Vec::with_capacity(8);
    inputs.extend_from_slice(&bytes32_to_fields(final_root));
    inputs.extend_from_slice(&bytes32_to_fields(state_binding));
    let out = poseidon2_sponge_fields(&inputs);
    out.iter()
        .take(FRI_NUM_QUERIES)
        .map(|f| (f.0 as usize) % (FRI_DOMAIN_SIZE / 2))
        .collect()
}

pub struct RecursiveFriProver;

impl RecursiveFriProver {
    /// Generates a verifiable Goldilocks FRI proximity proof bound to the inductive state roots.
    pub fn prove_inductive_step(
        current_state_root: &[u8; 32],
        parent_state_root: &[u8; 32],
        parent_proof_hash: &[u8; 32],
    ) -> RecursiveProofPayload {
        let folded_digest = goldilocks_hash(parent_state_root, parent_proof_hash);
        let state_binding = goldilocks_hash(&folded_digest, current_state_root);

        // Construct deterministic degree < 8 polynomial from the bound state transcript
        let mut poly_inputs = Vec::with_capacity(12);
        poly_inputs.extend_from_slice(&bytes32_to_fields(parent_state_root));
        poly_inputs.extend_from_slice(&bytes32_to_fields(parent_proof_hash));
        poly_inputs.extend_from_slice(&bytes32_to_fields(current_state_root));
        let base_coeffs_a = poseidon2_sponge_fields(&poly_inputs);
        let base_coeffs_b = poseidon2_sponge_fields(&[
            base_coeffs_a[0],
            base_coeffs_a[1],
            base_coeffs_a[2],
            base_coeffs_a[3],
        ]);
        let initial_coeffs: Vec<u64> = base_coeffs_a
            .iter()
            .chain(base_coeffs_b.iter())
            .map(|f| f.0)
            .collect(); // 8 coefficients -> max degree 7

        // Evaluate polynomial over the 32-point multiplicative subgroup H_0
        let omega0 = domain_generator(FRI_DOMAIN_SIZE);
        let mut current_evals = Vec::with_capacity(FRI_DOMAIN_SIZE);
        let mut x = GoldilocksField::ONE;
        for _ in 0..FRI_DOMAIN_SIZE {
            current_evals.push(eval_poly(&initial_coeffs, x));
            x = x.mul(omega0);
        }

        // Fold across 3 rounds while recording Merkle trees and folded polynomial coefficients
        let mut fri_layer_roots = Vec::with_capacity(FRI_ROUNDS);
        let mut layer_trees = Vec::with_capacity(FRI_ROUNDS);
        let mut layer_pairs: Vec<Vec<(GoldilocksField, GoldilocksField)>> = Vec::with_capacity(FRI_ROUNDS);
        let mut running_coeffs = initial_coeffs;

        for round in 0..FRI_ROUNDS {
            let domain_sz = FRI_DOMAIN_SIZE >> round;
            let half = domain_sz / 2;
            let mut leaves = Vec::with_capacity(half);
            let mut pairs = Vec::with_capacity(half);

            for i in 0..half {
                let f_pos = current_evals[i];
                let f_neg = current_evals[i + half];
                pairs.push((f_pos, f_neg));
                leaves.push(hash_pair(f_pos, f_neg));
            }

            let tree = build_merkle_tree(&leaves);
            let root = *tree.last().unwrap().first().unwrap();
            let alpha = derive_fiat_shamir_challenge(round, &root, &state_binding);

            fri_layer_roots.push(root);
            layer_trees.push(tree);
            layer_pairs.push(pairs);

            // Compute next layer evaluations via algebraic FRI fold
            let round_omega = domain_generator(domain_sz);
            let mut x_i = GoldilocksField::ONE;
            let mut next_evals = Vec::with_capacity(half);
            for i in 0..half {
                let (fp, fn_) = layer_pairs[round][i];
                next_evals.push(fold_pair(fp, fn_, x_i, alpha));
                x_i = x_i.mul(round_omega);
            }
            current_evals = next_evals;

            // Track folded polynomial coefficients directly: P_next(Y) = P_even(Y) + alpha * P_odd(Y)
            let mut next_coeffs = Vec::with_capacity(running_coeffs.len() / 2);
            for j in (0..running_coeffs.len()).step_by(2) {
                let even = GoldilocksField::new(running_coeffs[j]);
                let odd = GoldilocksField::new(running_coeffs[j + 1]);
                next_coeffs.push(even.add(alpha.mul(odd)).0);
            }
            running_coeffs = next_coeffs;
        }

        // Derive Fiat-Shamir query positions cleanly across all rounds
        let query_indices = derive_query_indices(fri_layer_roots.last().unwrap(), &state_binding);
        let mut queries = Vec::with_capacity(query_indices.len());

        for init_pos in query_indices {
            let mut layer_openings = Vec::with_capacity(FRI_ROUNDS);
            let mut pos = init_pos;
            for round in 0..FRI_ROUNDS {
                let half = (FRI_DOMAIN_SIZE >> round) / 2;
                let pair_idx = pos % half;
                let (fp, fn_) = layer_pairs[round][pair_idx];
                layer_openings.push(FriLayerOpening {
                    pair_index: pair_idx,
                    eval_pos: fp.0,
                    eval_neg: fn_.0,
                    merkle_path: open_merkle(&layer_trees[round], pair_idx),
                });
                pos = pair_idx;
            }
            queries.push(FriQueryOpening {
                initial_pos: init_pos,
                layer_openings,
            });
        }

        RecursiveProofPayload {
            trace_commitments: vec![state_binding],
            fri_layer_roots,
            queries,
            final_poly_coeffs: running_coeffs,
        }
    }
}

pub struct RecursiveFriVerifier;

impl RecursiveFriVerifier {
    /// Target proof payload size in bytes (~44.2 KB upper budget)
    pub const TARGET_PROOF_SIZE_BYTES: usize = 44_200;
    /// Maximum allowed proof size
    pub const MAX_PROOF_SIZE_BYTES: usize = 48_000;

    /// Verifies that a recursive block proof satisfies Fiat-Shamir binding,
    /// Merkle path authentication, FRI folding equations across all rounds,
    /// and low-degree final polynomial evaluation.
    pub fn verify_inductive_step(
        current_state_root: &[u8; 32],
        parent_state_root: &[u8; 32],
        parent_proof_hash: &[u8; 32],
        proof_payload: &RecursiveProofPayload,
    ) -> bool {
        let serialized_len = bincode::serialize(proof_payload).map(|b| b.len()).unwrap_or(0);
        if serialized_len > Self::MAX_PROOF_SIZE_BYTES || serialized_len == 0 {
            return false;
        }

        if proof_payload.fri_layer_roots.len() != FRI_ROUNDS
            || proof_payload.trace_commitments.is_empty()
            || proof_payload.final_poly_coeffs.is_empty()
            || proof_payload.final_poly_coeffs.len() > 4
        {
            return false;
        }

        // 1. State transition transcript binding
        let folded_digest = goldilocks_hash(parent_state_root, parent_proof_hash);
        let state_binding = goldilocks_hash(&folded_digest, current_state_root);
        if proof_payload.trace_commitments[0] != state_binding || state_binding == [0u8; 32] {
            return false;
        }

        Self::verify_bound_queries(&state_binding, proof_payload)
    }

    fn verify_bound_queries(
        state_binding: &[u8; 32],
        proof_payload: &RecursiveProofPayload,
    ) -> bool {
        // 2. Recompute expected query positions from Fiat-Shamir transcript
        let expected_queries =
            derive_query_indices(proof_payload.fri_layer_roots.last().unwrap(), state_binding);
        if proof_payload.queries.len() != expected_queries.len() {
            return false;
        }

        // 3. Recompute per-layer challenges
        let mut alphas = Vec::with_capacity(FRI_ROUNDS);
        for (round, root) in proof_payload.fri_layer_roots.iter().enumerate() {
            alphas.push(derive_fiat_shamir_challenge(round, root, state_binding));
        }

        // 4. Verify every query's Merkle paths, FRI folding steps, and final polynomial evaluation
        for (q_idx, q) in proof_payload.queries.iter().enumerate() {
            if q.initial_pos != expected_queries[q_idx] || q.layer_openings.len() != FRI_ROUNDS {
                return false;
            }

            let mut expected_pair_idx = q.initial_pos;
            let mut prev_folded: Option<GoldilocksField> = None;

            for round in 0..FRI_ROUNDS {
                let domain_sz = FRI_DOMAIN_SIZE >> round;
                let half = domain_sz / 2;
                let opening = &q.layer_openings[round];

                if opening.pair_index != expected_pair_idx % half {
                    return false;
                }

                let f_pos = GoldilocksField::new(opening.eval_pos);
                let f_neg = GoldilocksField::new(opening.eval_neg);
                let leaf = hash_pair(f_pos, f_neg);
                if !verify_merkle(
                    leaf,
                    opening.pair_index,
                    &opening.merkle_path,
                    &proof_payload.fri_layer_roots[round],
                ) {
                    return false;
                }

                // Check consistency with the folded evaluation from the previous round
                if let Some(expected_val) = prev_folded {
                    // Since expected_pair_idx < domain_sz, determine whether it landed on +x or -x
                    let actual_val = if expected_pair_idx < half { f_pos } else { f_neg };
                    if actual_val != expected_val {
                        return false;
                    }
                }

                let round_omega = domain_generator(domain_sz);
                let x_i = round_omega.pow(opening.pair_index as u64);
                prev_folded = Some(fold_pair(f_pos, f_neg, x_i, alphas[round]));
                expected_pair_idx = opening.pair_index;
            }

            // Final check: folded value at final reduced domain point equals final low-degree polynomial
            let final_domain_sz = FRI_DOMAIN_SIZE >> FRI_ROUNDS; // 4
            let final_omega = domain_generator(final_domain_sz);
            let final_x = final_omega.pow(expected_pair_idx as u64);
            let expected_poly_eval = eval_poly(&proof_payload.final_poly_coeffs, final_x);
            if prev_folded != Some(expected_poly_eval) {
                return false;
            }
        }

        true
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

        let payload = RecursiveFriProver::prove_inductive_step(&curr_root, &parent_root, &parent_proof);
        assert!(RecursiveFriVerifier::verify_inductive_step(
            &curr_root,
            &parent_root,
            &parent_proof,
            &payload
        ));

        // Reject tampered evaluation or forged state root
        let mut forged = payload.clone();
        forged.queries[0].layer_openings[0].eval_pos ^= 1;
        assert!(!RecursiveFriVerifier::verify_inductive_step(
            &curr_root,
            &parent_root,
            &parent_proof,
            &forged
        ));

        assert!(!RecursiveFriVerifier::verify_inductive_step(
            &[0x99u8; 32],
            &parent_root,
            &parent_proof,
            &payload
        ));
    }
}
