//! Shielded Spend AIR (Plonky3 Zero-Knowledge `HidingFriPcs` STARK)
//!
//! Enforces algebraically inside a 32-row Plonky3 `p3_uni_stark` AIR over
//! Goldilocks + `BinomialExtensionField<Goldilocks, 2>` with `HidingFriPcs` +
//! `MerkleTreeHidingMmcs` (256-bit leaf blinding salt + 4 random codewords):
//! 1. Nullifier derivation: `N == Poseidon2(sk, leaf_index_le)` (Row 0, `sk` & `leaf_index` private)
//! 2. Input note commitment: `H_leaf == Poseidon2(input_value_le, blinding_r)` (Row 1, `blinding_r` private)
//! 3. Value conservation: `input_value == Sum(V_out) + public_fee + net_delta`
//! 4. MMR inclusion path: up to 30 native Poseidon2 2-to-1 levels linking `H_leaf -> public.state_root` (Rows 2..31)
//! 5. Non-negative 16-bit bitwise limb range checks (non-wrapping `< GOLDILOCKS_ORDER`) on every output value

use crate::gadgets::range_check::verify_range_64;
use crate::recursive::p3_backend::{
    build_spend_config, eval_poseidon2_perm_row, fill_poseidon2_perm_row, to_p3, SpendP3Config,
    Val, POSEIDON2_PERM_COLS,
};
use crate::recursive::RecursiveFriVerifier;
use p3_air::{Air, AirBuilder, AirBuilderWithPublicValues, BaseAir};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_uni_stark::{prove, verify, Proof};
use proofcash_crypto::blake3_digest;
use proofcash_crypto::poseidon2::{
    bytes32_to_limbs4_exact, bytes32_to_limbs4_mod, goldilocks_hash, goldilocks_hash_initial_state,
    goldilocks_hash_node, pack_32_bytes_injective, POSEIDON2_NODE_TAG, POSEIDON2_WIDTH,
};
use proofcash_crypto::GoldilocksField;
use serde::{Deserialize, Serialize};

pub const SPEND_MAX_MMR_DEPTH: usize = 30;
const SPEND_ROWS: usize = 2 + SPEND_MAX_MMR_DEPTH; // 32 rows (power of 2)
const CAP_MSG_TAG: u64 = 0x504F_5332_4D4D_5233; // "POS2MMR3"
const SPEND_DOMAIN_TAG: &[u8] = b"ProofCash_P3_Spend_v3";

// Trace column offsets after POSEIDON2_PERM_COLS (130)
const COL_IS_SLOT0: usize = POSEIDON2_PERM_COLS; // 130
const COL_IS_SLOT1: usize = POSEIDON2_PERM_COLS + 1; // 131
const COL_IS_MMR: usize = POSEIDON2_PERM_COLS + 2; // 132
const COL_C: usize = POSEIDON2_PERM_COLS + 3; // 133..137
const COL_SIB: usize = POSEIDON2_PERM_COLS + 7; // 137..141
const COL_DIR: usize = POSEIDON2_PERM_COLS + 11; // 141
const COL_ACTIVE: usize = POSEIDON2_PERM_COLS + 12; // 142
const SPEND_WIDTH: usize = POSEIDON2_PERM_COLS + 13; // 143

/// Private witness supplied for spending an unspent coin
#[derive(Clone, Debug)]
pub struct SpendWitness {
    /// Secret spending key
    pub secret_key: [u8; 32],
    /// Leaf index in the MMR accumulator
    pub leaf_index: u64,
    /// Unspent input value (in Pico-Joules)
    pub input_value: u64,
    /// Blinding factor used in commitment
    pub blinding_r: [u8; 32],
    /// Intermediate MMR sibling hashes leading from leaf commitment to `public.state_root`
    pub mmr_path: Vec<[u8; 32]>,
    /// Per-level direction flags (`true` if current hash is right child, `false` if left child).
    /// When empty, defaults to `((leaf_index >> depth) & 1) == 1`.
    pub mmr_dirs: Vec<bool>,
    /// Range decomposition limbs for output values (four 16-bit limbs each)
    pub output_limbs: Vec<[GoldilocksField; 4]>,
}

/// Public inputs visible to validators
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendPublicInputs {
    /// Published nullifier preventing double-spending
    pub nullifier: [u8; 32],
    /// State root of the active or historical MMR accumulator
    pub state_root: [u8; 32],
    /// Output commitment values
    pub output_values: Vec<u64>,
    /// Public transaction fee
    pub public_fee: u64,
    /// Net commutative delta amount
    pub net_delta: i64,
}

/// Serializable zero-knowledge spend proof payload embedded inside `Transaction.zk_proof`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkTransactionProof {
    pub public_inputs: SpendPublicInputs,
    pub output_limbs: Vec<[u64; 4]>,
    pub proof_nonce: [u8; 32],
    pub p3_proof_bytes: Vec<u8>,
}

/// 32-row Plonky3 ZK AIR for ProofCash shielded spends.
/// Public values layout (11 Goldilocks elements):
/// - `0..4`: `nullifier_fields`
/// - `4`: `input_val_limb0`
/// - `5`: `input_val_limb1`
/// - `6`: `check_state_root` (`1` if `state_root != [0; 32]`, else `0`)
/// - `7..11`: `state_root_fields`
pub struct SpendStateP3Air;

impl<F> BaseAir<F> for SpendStateP3Air {
    fn width(&self) -> usize {
        SPEND_WIDTH
    }
}

impl<AB: AirBuilderWithPublicValues> Air<AB> for SpendStateP3Air {
    fn eval(&self, builder: &mut AB) {
        let pis = builder.public_values();
        let nullifier: [AB::Expr; 4] = core::array::from_fn(|i| pis[i].into());
        let in_limb0: AB::Expr = pis[4].into();
        let in_limb1: AB::Expr = pis[5].into();
        let check_root: AB::Expr = pis[6].into();
        let state_root: [AB::Expr; 4] = core::array::from_fn(|i| pis[7 + i].into());

        let main = builder.main();
        let local = main.row_slice(0).expect("local row");
        let next = main.row_slice(1).expect("next row");

        // 1. Complete 12-wide Poseidon2 permutation with hardcoded Grain-LFSR round constants
        let perm_out = eval_poseidon2_perm_row(builder, &local);

        let is_slot0: AB::Expr = local[COL_IS_SLOT0].into();
        let is_slot1: AB::Expr = local[COL_IS_SLOT1].into();
        let is_mmr: AB::Expr = local[COL_IS_MMR].into();
        let dir: AB::Expr = local[COL_DIR].into();
        let active: AB::Expr = local[COL_ACTIVE].into();
        let one = AB::Expr::ONE;

        // 2. Boolean constraints & exclusive one-hot phase
        builder.assert_bool(is_slot0.clone());
        builder.assert_bool(is_slot1.clone());
        builder.assert_bool(is_mmr.clone());
        builder.assert_bool(dir.clone());
        builder.assert_bool(active.clone());
        builder.assert_eq(is_slot0.clone() + is_slot1.clone() + is_mmr.clone(), one.clone());

        // 3. Unforgeable phase progression: row 0 = slot0, row 1 = slot1, rows 2..31 = mmr
        {
            let mut first = builder.when_first_row();
            first.assert_eq(is_slot0.clone(), one.clone());
            first.assert_eq(is_slot1.clone(), AB::Expr::ZERO);
            first.assert_eq(is_mmr.clone(), AB::Expr::ZERO);
        }
        {
            let mut trans = builder.when_transition();
            let n_slot1: AB::Expr = next[COL_IS_SLOT1].into();
            let n_mmr: AB::Expr = next[COL_IS_MMR].into();
            trans.assert_zero(is_slot0.clone() * (n_slot1 - one.clone()));
            trans.assert_zero(is_slot1.clone() * (n_mmr.clone() - one.clone()));
            trans.assert_zero(is_mmr.clone() * (n_mmr - one.clone()));
        }

        let cap_msg = AB::Expr::from_u64(CAP_MSG_TAG);
        let cap_node = AB::Expr::from_u64(POSEIDON2_NODE_TAG);
        let len_64 = AB::Expr::from_u64(64);
        let len_8 = AB::Expr::from_u64(8);

        // 4. Slot 0 (Row 0): Nullifier = Poseidon2(sk, leaf_index_le)
        builder.assert_zero(is_slot0.clone() * (local[10].into() - cap_msg.clone()));
        builder.assert_zero(is_slot0.clone() * (local[11].into() - len_64.clone()));
        for j in 0..4 {
            builder.assert_zero(is_slot0.clone() * (perm_out[j].clone() - nullifier[j].clone()));
        }

        // 5. Slot 1 (Row 1): Commitment = Poseidon2(input_value_le, blinding_r)
        builder.assert_zero(is_slot1.clone() * (local[0].into() - in_limb0));
        builder.assert_zero(is_slot1.clone() * (local[1].into() - in_limb1));
        builder.assert_zero(is_slot1.clone() * local[2].into());
        builder.assert_zero(is_slot1.clone() * local[3].into());
        builder.assert_zero(is_slot1.clone() * local[4].into());
        builder.assert_zero(is_slot1.clone() * (local[10].into() - cap_msg));
        builder.assert_zero(is_slot1.clone() * (local[11].into() - len_64));

        // 6. MMR rows (2..31): active steps bind (dir ? sib : C, dir ? C : sib) -> perm_out
        let one_minus_dir = one.clone() - dir.clone();
        let mmr_active = is_mmr.clone() * active.clone();
        for j in 0..4 {
            let c_j: AB::Expr = local[COL_C + j].into();
            let s_j: AB::Expr = local[COL_SIB + j].into();
            let left_in = one_minus_dir.clone() * c_j.clone() + dir.clone() * s_j.clone();
            let right_in = dir.clone() * c_j + one_minus_dir.clone() * s_j;
            builder.assert_zero(mmr_active.clone() * (local[j].into() - left_in));
            builder.assert_zero(mmr_active.clone() * (local[4 + j].into() - right_in));
        }
        builder.assert_zero(mmr_active.clone() * local[8].into());
        builder.assert_zero(mmr_active.clone() * local[9].into());
        builder.assert_zero(mmr_active.clone() * (local[10].into() - cap_node));
        builder.assert_zero(mmr_active * (local[11].into() - len_8));

        // 7. Carry C[0..4] across rows: Slot 1 copies H_leaf; MMR updates iff active == 1
        {
            let mut trans = builder.when_transition();
            let one_minus_active = one - active.clone();
            for j in 0..4 {
                let next_c: AB::Expr = next[COL_C + j].into();
                let cur_c: AB::Expr = local[COL_C + j].into();
                trans.assert_zero(is_slot1.clone() * (next_c.clone() - perm_out[j].clone()));
                let carried = active.clone() * perm_out[j].clone() + one_minus_active.clone() * cur_c;
                trans.assert_zero(is_mmr.clone() * (next_c - carried));
            }
        }

        // 8. Final row (Row 31): anchor final MMR hash to public.state_root
        {
            let mut last = builder.when_last_row();
            let one_minus_active = AB::Expr::ONE - active.clone();
            for j in 0..4 {
                let cur_c: AB::Expr = local[COL_C + j].into();
                let final_c = active.clone() * perm_out[j].clone() + one_minus_active.clone() * cur_c;
                last.assert_zero(check_root.clone() * (final_c - state_root[j].clone()));
            }
        }
    }
}

/// Computes the exact expected input balance from public outputs, fee, and net delta.
/// Returns `None` on overflow/underflow or negative net balance.
fn expected_input_balance(public: &SpendPublicInputs) -> Option<u64> {
    let mut sum_out: i128 = 0;
    for &v in &public.output_values {
        sum_out = sum_out.checked_add(v as i128)?;
    }
    let total = sum_out
        .checked_add(public.public_fee as i128)?
        .checked_add(public.net_delta as i128)?;
    if total < 0 || total > (u64::MAX as i128) {
        return None;
    }
    Some(total as u64)
}

fn compute_spend_public_binding(
    public: &SpendPublicInputs,
    output_limbs: &[[u64; 4]],
    proof_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::new();
    buf.extend_from_slice(SPEND_DOMAIN_TAG);
    buf.extend_from_slice(&public.nullifier);
    buf.extend_from_slice(&public.state_root);
    buf.extend_from_slice(&(public.output_values.len() as u64).to_le_bytes());
    for &v in &public.output_values {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    buf.extend_from_slice(&(output_limbs.len() as u64).to_le_bytes());
    for limbs in output_limbs {
        for &l in limbs {
            buf.extend_from_slice(&l.to_le_bytes());
        }
    }
    buf.extend_from_slice(&public.public_fee.to_le_bytes());
    buf.extend_from_slice(&public.net_delta.to_le_bytes());
    buf.extend_from_slice(proof_nonce);
    blake3_digest(&buf)
}

fn spend_domain_with_binding(pub_binding: &[u8; 32]) -> Vec<u8> {
    let mut d = Vec::with_capacity(SPEND_DOMAIN_TAG.len() + 32);
    d.extend_from_slice(SPEND_DOMAIN_TAG);
    d.extend_from_slice(pub_binding);
    d
}

fn spend_public_values(
    nullifier_fields: [GoldilocksField; 4],
    val_limb0: GoldilocksField,
    val_limb1: GoldilocksField,
    check_state_root: bool,
    state_root_fields: [GoldilocksField; 4],
) -> Vec<Val> {
    let mut pis = Vec::with_capacity(11);
    for l in nullifier_fields {
        pis.push(to_p3(l));
    }
    pis.push(to_p3(val_limb0));
    pis.push(to_p3(val_limb1));
    pis.push(if check_state_root { Val::ONE } else { Val::ZERO });
    for l in state_root_fields {
        pis.push(to_p3(l));
    }
    pis
}

pub struct ShieldedSpendAir;

impl ShieldedSpendAir {
    /// Evaluates the complete set of spend constraints directly against witness & public inputs.
    /// Returns a list of constraint residuals (all must equal ZERO).
    pub fn evaluate_constraints(
        witness: &SpendWitness,
        public: &SpendPublicInputs,
    ) -> Vec<GoldilocksField> {
        let mut residuals = Vec::new();

        // 1. Nullifier derivation check: N == Poseidon2(sk, idx)
        let mut idx_bytes = [0u8; 32];
        idx_bytes[0..8].copy_from_slice(&witness.leaf_index.to_le_bytes());
        let expected_nullifier = goldilocks_hash(&witness.secret_key, &idx_bytes);

        residuals.push(if expected_nullifier == public.nullifier {
            GoldilocksField::ZERO
        } else {
            GoldilocksField::ONE
        });

        // 2. Value conservation check: Sum(V_in) == Sum(V_out) + Fee + net_delta
        let conservation_diff = match expected_input_balance(public) {
            Some(expected_in) if witness.input_value == expected_in => GoldilocksField::ZERO,
            _ => GoldilocksField::ONE,
        };
        residuals.push(conservation_diff);

        // 3. Enforce exact cardinality match & 16-bit non-wrapping range checks on all output values
        if public.output_values.len() != witness.output_limbs.len() {
            residuals.push(GoldilocksField::ONE);
        } else {
            for (val, limbs) in public.output_values.iter().zip(witness.output_limbs.iter()) {
                residuals.push(verify_range_64(GoldilocksField::new(*val), limbs));
            }
        }

        // 4. Merkle Mountain Range (MMR) inclusion verification when state_root is anchored
        if public.state_root != [0u8; 32] {
            if witness.mmr_path.len() > SPEND_MAX_MMR_DEPTH {
                residuals.push(GoldilocksField::ONE);
            } else {
                let mut val_bytes = [0u8; 32];
                val_bytes[0..8].copy_from_slice(&witness.input_value.to_le_bytes());
                let mut cur_hash = goldilocks_hash(&val_bytes, &witness.blinding_r);
                for (depth, sibling) in witness.mmr_path.iter().enumerate() {
                    let is_right = witness
                        .mmr_dirs
                        .get(depth)
                        .copied()
                        .unwrap_or(((witness.leaf_index >> depth) & 1) == 1);
                    cur_hash = if is_right {
                        goldilocks_hash_node(sibling, &cur_hash)
                    } else {
                        goldilocks_hash_node(&cur_hash, sibling)
                    };
                }
                residuals.push(if cur_hash == public.state_root {
                    GoldilocksField::ZERO
                } else {
                    GoldilocksField::ONE
                });
            }
        }

        residuals
    }

    /// Proves a shielded spend witness using a Plonky3 zero-knowledge `HidingFriPcs` STARK.
    /// Zero secret witness values (`secret_key`, `blinding_r`, `leaf_index`, `mmr_path`) are revealed.
    pub fn prove_transaction(
        witness: &SpendWitness,
        public: &SpendPublicInputs,
    ) -> Result<ZkTransactionProof, &'static str> {
        let residuals = Self::evaluate_constraints(witness, public);
        if residuals.into_iter().any(|r| r != GoldilocksField::ZERO) {
            return Err("Spend AIR constraints unsatisfied");
        }
        let Some(nullifier_fields) = bytes32_to_limbs4_exact(&public.nullifier) else {
            return Err("Nullifier is not canonically Goldilocks-encoded");
        };
        let state_root_fields = if public.state_root != [0u8; 32] {
            let Some(sf) = bytes32_to_limbs4_exact(&public.state_root) else {
                return Err("State root is not canonically Goldilocks-encoded");
            };
            sf
        } else {
            [GoldilocksField::ZERO; 4]
        };

        let mut val_bytes = [0u8; 32];
        val_bytes[0..8].copy_from_slice(&witness.input_value.to_le_bytes());
        let val_limbs = pack_32_bytes_injective(&val_bytes);

        let mut values = vec![Val::ZERO; SPEND_ROWS * SPEND_WIDTH];

        // Row 0: Nullifier = goldilocks_hash(secret_key, leaf_index_le)
        let mut idx_bytes = [0u8; 32];
        idx_bytes[0..8].copy_from_slice(&witness.leaf_index.to_le_bytes());
        let s0 = goldilocks_hash_initial_state(&witness.secret_key, &idx_bytes);
        {
            let row = &mut values[0..SPEND_WIDTH];
            let _ = fill_poseidon2_perm_row(row, s0);
            row[COL_IS_SLOT0] = Val::ONE;
        }

        // Row 1: Note commitment = goldilocks_hash(input_value_le, blinding_r)
        let s1 = goldilocks_hash_initial_state(&val_bytes, &witness.blinding_r);
        let mut cur_hash_fields = {
            let row = &mut values[SPEND_WIDTH..2 * SPEND_WIDTH];
            let out = fill_poseidon2_perm_row(row, s1);
            row[COL_IS_SLOT1] = Val::ONE;
            [out[0], out[1], out[2], out[3]]
        };

        // Rows 2..31: Up to 30 native Poseidon2 MMR path steps
        for level in 0..SPEND_MAX_MMR_DEPTH {
            let row_idx = 2 + level;
            let row = &mut values[row_idx * SPEND_WIDTH..(row_idx + 1) * SPEND_WIDTH];
            row[COL_IS_MMR] = Val::ONE;
            for j in 0..4 {
                row[COL_C + j] = to_p3(cur_hash_fields[j]);
            }
            if level < witness.mmr_path.len() {
                let sib_fields = bytes32_to_limbs4_mod(&witness.mmr_path[level]);
                let is_right = witness
                    .mmr_dirs
                    .get(level)
                    .copied()
                    .unwrap_or(((witness.leaf_index >> level) & 1) == 1);
                let mut init = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
                if is_right {
                    init[0..4].copy_from_slice(&sib_fields);
                    init[4..8].copy_from_slice(&cur_hash_fields);
                } else {
                    init[0..4].copy_from_slice(&cur_hash_fields);
                    init[4..8].copy_from_slice(&sib_fields);
                }
                init[10] = GoldilocksField::new(POSEIDON2_NODE_TAG);
                init[11] = GoldilocksField::new(8);
                let out = fill_poseidon2_perm_row(row, init);
                for j in 0..4 {
                    row[COL_SIB + j] = to_p3(sib_fields[j]);
                }
                row[COL_DIR] = if is_right { Val::ONE } else { Val::ZERO };
                row[COL_ACTIVE] = Val::ONE;
                cur_hash_fields = [out[0], out[1], out[2], out[3]];
            } else {
                // Inactive pass-through row carrying `cur_hash_fields` unchanged
                let _ = fill_poseidon2_perm_row(row, [GoldilocksField::ZERO; POSEIDON2_WIDTH]);
                row[COL_ACTIVE] = Val::ZERO;
            }
        }

        let output_limbs_u64: Vec<[u64; 4]> = witness
            .output_limbs
            .iter()
            .map(|l| [l[0].0, l[1].0, l[2].0, l[3].0])
            .collect();
        let proof_nonce = blake3_digest(
            &[
                b"SPEND_NONCE_V3".as_slice(),
                &witness.secret_key,
                &witness.blinding_r,
                &public.nullifier,
            ]
            .concat(),
        );
        let pub_binding = compute_spend_public_binding(public, &output_limbs_u64, &proof_nonce);
        let rng_seed = blake3_digest(
            &[
                b"SPEND_ZK_SEED_V3".as_slice(),
                &witness.secret_key,
                &witness.blinding_r,
                &proof_nonce,
            ]
            .concat(),
        );
        let domain = spend_domain_with_binding(&pub_binding);
        let pis = spend_public_values(
            nullifier_fields,
            val_limbs[0],
            val_limbs[1],
            public.state_root != [0u8; 32],
            state_root_fields,
        );

        let trace = RowMajorMatrix::new(values, SPEND_WIDTH);
        let config = build_spend_config(&domain, rng_seed);
        let proof: Proof<SpendP3Config> = prove(&config, &SpendStateP3Air, trace, &pis);
        let p3_proof_bytes = bincode::serialize(&proof).map_err(|_| "Proof serialization failed")?;

        let zk = ZkTransactionProof {
            public_inputs: public.clone(),
            output_limbs: output_limbs_u64,
            proof_nonce,
            p3_proof_bytes,
        };
        let encoded_len = bincode::serialize(&zk).map(|b| b.len()).unwrap_or(usize::MAX);
        if encoded_len > RecursiveFriVerifier::MAX_PROOF_SIZE_BYTES {
            return Err("Spend proof exceeded MAX_PROOF_SIZE_BYTES");
        }
        Ok(zk)
    }

    /// Verifies a deserialized `ZkTransactionProof` strictly against Plonky3 `HidingFriPcs` AIR
    /// identities, value conservation, 16-bit non-wrapping range checks, nullifier derivation,
    /// and MMR root binding.
    pub fn verify_transaction_proof(proof: &ZkTransactionProof) -> bool {
        let serialized_len = bincode::serialize(proof).map(|b| b.len()).unwrap_or(0);
        if serialized_len == 0 || serialized_len > RecursiveFriVerifier::MAX_PROOF_SIZE_BYTES {
            return false;
        }
        if proof.public_inputs.output_values.len() != proof.output_limbs.len() {
            return false;
        }
        for (val, limb_u64) in proof
            .public_inputs
            .output_values
            .iter()
            .zip(proof.output_limbs.iter())
        {
            let limbs = [
                GoldilocksField::new(limb_u64[0]),
                GoldilocksField::new(limb_u64[1]),
                GoldilocksField::new(limb_u64[2]),
                GoldilocksField::new(limb_u64[3]),
            ];
            if verify_range_64(GoldilocksField::new(*val), &limbs) != GoldilocksField::ZERO {
                return false;
            }
        }
        let Some(expected_in) = expected_input_balance(&proof.public_inputs) else {
            return false;
        };
        let mut val_bytes = [0u8; 32];
        val_bytes[0..8].copy_from_slice(&expected_in.to_le_bytes());
        let val_limbs = pack_32_bytes_injective(&val_bytes);

        let Some(nullifier_fields) = bytes32_to_limbs4_exact(&proof.public_inputs.nullifier) else {
            return false;
        };
        let state_root_fields = if proof.public_inputs.state_root != [0u8; 32] {
            let Some(sf) = bytes32_to_limbs4_exact(&proof.public_inputs.state_root) else {
                return false;
            };
            sf
        } else {
            [GoldilocksField::ZERO; 4]
        };

        let raw = &proof.p3_proof_bytes;
        // Guard against `p3-uni-stark` 0.3.0 unchecked `1 << degree_bits` shift panic on malformed bytes.
        // With `HidingFriPcs` (`is_zk = 1`) on 32 rows (`log2 = 5`), valid `degree_bits` is strictly `6` (or `5`).
        if raw.len() < 8 {
            return false;
        }
        let degree_bits_tail = u64::from_le_bytes(raw[raw.len() - 8..].try_into().unwrap());
        if degree_bits_tail != 6 && degree_bits_tail != 5 {
            return false;
        }
        let Ok(p3_proof) = bincode::deserialize::<Proof<SpendP3Config>>(raw) else {
            return false;
        };
        let pub_binding = compute_spend_public_binding(
            &proof.public_inputs,
            &proof.output_limbs,
            &proof.proof_nonce,
        );
        let domain = spend_domain_with_binding(&pub_binding);
        let pis = spend_public_values(
            nullifier_fields,
            val_limbs[0],
            val_limbs[1],
            proof.public_inputs.state_root != [0u8; 32],
            state_root_fields,
        );
        let config = build_spend_config(&domain, [0u8; 32]);
        verify(&config, &SpendStateP3Air, &p3_proof, &pis).is_ok()
    }

    /// Helper computing a note leaf commitment matching Row 1 of `SpendStateP3Air`.
    pub fn compute_note_commitment(value: u64, blinding_r: &[u8; 32]) -> [u8; 32] {
        let mut val_bytes = [0u8; 32];
        val_bytes[0..8].copy_from_slice(&value.to_le_bytes());
        goldilocks_hash(&val_bytes, blinding_r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proofcash_core::MerkleMountainRange;

    #[test]
    fn test_valid_spend_constraints() {
        let sk = [0x11; 32];
        let mut idx_bytes = [0u8; 32];
        idx_bytes[0..8].copy_from_slice(&5u64.to_le_bytes());
        let nullifier = goldilocks_hash(&sk, &idx_bytes);

        let witness = SpendWitness {
            secret_key: sk,
            leaf_index: 5,
            input_value: 1000,
            blinding_r: [0x22; 32],
            mmr_path: vec![],
            mmr_dirs: vec![],
            output_limbs: vec![
                [
                    GoldilocksField::new(400),
                    GoldilocksField::ZERO,
                    GoldilocksField::ZERO,
                    GoldilocksField::ZERO,
                ],
                [
                    GoldilocksField::new(590),
                    GoldilocksField::ZERO,
                    GoldilocksField::ZERO,
                    GoldilocksField::ZERO,
                ],
            ],
        };
        let public = SpendPublicInputs {
            nullifier,
            state_root: [0; 32],
            output_values: vec![400, 590],
            public_fee: 10,
            net_delta: 0,
        };
        let res = ShieldedSpendAir::evaluate_constraints(&witness, &public);
        assert!(res.into_iter().all(|r| r == GoldilocksField::ZERO));
    }

    #[test]
    fn test_inflation_counterfeit_fails() {
        let sk = [0x11; 32];
        let mut idx_bytes = [0u8; 32];
        idx_bytes[0..8].copy_from_slice(&5u64.to_le_bytes());
        let nullifier = goldilocks_hash(&sk, &idx_bytes);

        let witness = SpendWitness {
            secret_key: sk,
            leaf_index: 5,
            input_value: 1000,
            blinding_r: [0x22; 32],
            mmr_path: vec![],
            mmr_dirs: vec![],
            output_limbs: vec![[
                GoldilocksField::new(5000),
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
            ]],
        };
        let public = SpendPublicInputs {
            nullifier,
            state_root: [0; 32],
            output_values: vec![5000],
            public_fee: 10,
            net_delta: 0,
        };
        let res = ShieldedSpendAir::evaluate_constraints(&witness, &public);
        assert!(res.into_iter().any(|r| r != GoldilocksField::ZERO));
    }

    #[test]
    fn test_full_mmr_bound_spend_stark_proves_and_rejects_forgery() {
        let sk = [0x33u8; 32];
        let blinding = [0x44u8; 32];
        let input_value = 50_000u64;
        let leaf = ShieldedSpendAir::compute_note_commitment(input_value, &blinding);

        let mut mmr = MerkleMountainRange::new();
        mmr.append([0x01u8; 32]);
        mmr.append(leaf);
        mmr.append([0x02u8; 32]);
        mmr.append([0x03u8; 32]);
        mmr.append([0x04u8; 32]);
        let state_root = mmr.root();
        let (mmr_path, mmr_dirs) = mmr.proof_for_leaf(1).unwrap();

        let mut idx_bytes = [0u8; 32];
        idx_bytes[0..8].copy_from_slice(&1u64.to_le_bytes());
        let nullifier = goldilocks_hash(&sk, &idx_bytes);

        let witness = SpendWitness {
            secret_key: sk,
            leaf_index: 1,
            input_value,
            blinding_r: blinding,
            mmr_path,
            mmr_dirs,
            output_limbs: vec![[
                GoldilocksField::new(49_500),
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
            ]],
        };
        let public = SpendPublicInputs {
            nullifier,
            state_root,
            output_values: vec![49_500],
            public_fee: 500,
            net_delta: 0,
        };

        let t0 = std::time::Instant::now();
        let proof = ShieldedSpendAir::prove_transaction(&witness, &public)
            .expect("Plonky3 spend proof should succeed");
        let prove_ms = t0.elapsed().as_millis();
        let encoded_len = bincode::serialize(&proof).unwrap().len();
        eprintln!(
            "Plonky3 ZK Spend STARK: size={} bytes ({:.2} KB), prove={} ms",
            encoded_len,
            (encoded_len as f64) / 1024.0,
            prove_ms
        );
        let t1 = std::time::Instant::now();
        assert!(ShieldedSpendAir::verify_transaction_proof(&proof));
        eprintln!("Plonky3 ZK Spend STARK verify: {} ms", t1.elapsed().as_millis());

        // Tamper proof tail (degree_bits) -> reject without panicking
        let mut bad_bytes = proof.clone();
        let last = bad_bytes.p3_proof_bytes.len() - 1;
        bad_bytes.p3_proof_bytes[last] ^= 0xFF;
        assert!(!ShieldedSpendAir::verify_transaction_proof(&bad_bytes));

        // Tamper proof opening body (preserving degree_bits) -> reject via FRI verifier
        let mut bad_mid = proof.clone();
        let mid = bad_mid.p3_proof_bytes.len() / 2;
        bad_mid.p3_proof_bytes[mid] ^= 0xFF;
        assert!(!ShieldedSpendAir::verify_transaction_proof(&bad_mid));

        // Tamper public state root -> reject
        let mut bad_root = proof.clone();
        bad_root.public_inputs.state_root = [0x99; 32];
        assert!(!ShieldedSpendAir::verify_transaction_proof(&bad_root));

        // Tamper public fee -> reject
        let mut bad_fee = proof;
        bad_fee.public_inputs.public_fee = 501;
        assert!(!ShieldedSpendAir::verify_transaction_proof(&bad_fee));
    }
}
