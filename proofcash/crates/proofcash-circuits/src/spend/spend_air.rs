//! Shielded Spend AIR (Witness-Committed Zero-Knowledge DEEP-FRI STARK)
//!
//! Enforces algebraically inside a single blinded Goldilocks+Ext2 STARK (`N = 1024`, `W = 30`):
//! 1. Nullifier derivation: `N == Poseidon2(sk, leaf_index_le)` (Slot 0, `sk` & `leaf_index` private)
//! 2. Input note commitment: `H_leaf == Poseidon2(input_value_le, blinding_r)` (Slot 1, `blinding_r` private)
//! 3. Value conservation: `input_value == Sum(V_out) + public_fee + net_delta` (enforced at Slot 1 Row 32)
//! 4. MMR inclusion path: up to 30 native Poseidon2 2-to-1 levels linking `H_leaf -> public.state_root` (Slots 2..32)
//! 5. Non-negative 16-bit bitwise limb range checks (non-wrapping `< GOLDILOCKS_ORDER`) on every output value

use crate::gadgets::range_check::verify_range_64;
use crate::recursive::fri_verifier::{
    coset_eval_selectors, deep_stark_prove, deep_stark_verify, ext_mds_12, int_mds_12,
    interpolate_selectors, StarkAirEvaluator, FRI_BLOWUP,
};
use crate::recursive::{RecursiveFriVerifier, RecursiveProofPayload};
use proofcash_crypto::blake3_digest;
use proofcash_crypto::poseidon2::{
    apply_external_mds_12, apply_internal_mds_12, bytes32_to_limbs4_exact, bytes32_to_limbs4_mod,
    goldilocks_hash, goldilocks_hash_initial_state, goldilocks_hash_node, limbs4_to_bytes32,
    pack_32_bytes_injective, poseidon2_compress_fields, poseidon2_round_constant,
    POSEIDON2_NODE_TAG, POSEIDON2_WIDTH,
};
use proofcash_crypto::{GoldilocksExt2, GoldilocksField};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

pub const SPEND_MAX_MMR_DEPTH: usize = 30;
const SPEND_SLOTS: usize = 2 + SPEND_MAX_MMR_DEPTH; // 32 slots
const SPEND_STRIDE: usize = 32; // rows per Poseidon2 slot
const SPEND_N: usize = SPEND_SLOTS * SPEND_STRIDE; // 1024 rows
const SPEND_W: usize = 30; // 0..12 S, 12..24 S7, 24..28 C (carried hash), 28 dir, 29 active

const CAP_MSG_TAG: u64 = 0x504F_5332_4D4D_5233; // "POS2MMR3"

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
    pub fri_proof: RecursiveProofPayload,
}

struct SpendSelectors {
    coeffs: Vec<Vec<GoldilocksField>>,
    cosets: Vec<Vec<GoldilocksField>>,
}

fn spend_selectors() -> &'static SpendSelectors {
    static CELL: OnceLock<SpendSelectors> = OnceLock::new();
    CELL.get_or_init(|| {
        // 0..12 Pre_rc[0..12]
        // 12 is_init_mds (r == 0 for slots 0, 1)
        // 13 is_ext (r in 1..=30, ext rounds)
        // 14 is_int (r in 1..=30, int rounds)
        // 15 is_row0 (Slot 0 start: Nullifier capacity/padding check)
        // 16 is_row31 (Slot 0 end: Nullifier output check)
        // 17 is_row32 (Slot 1 start: Input value conservation check)
        // 18 is_row63 (Slot 1 end: copy H_leaf S[0..4] into C[0..4])
        // 19 is_slot_carry (r in 0..30 for slots >= 2: hold C, dir, active constant)
        // 20 is_mmr_transition (r == 31 for slots 1..31 -> next slot k+1 start)
        // 21 is_mmr_init (r == 0 for slots >= 2: enforce active/dir boolean & active -> ext_mds)
        // 22 is_mmr_end (r == 31 for slots >= 2: active -> copy S[0..4] to C[0..4])
        // 23 is_final_row (row == SPEND_N - 1: check C[0..4] == state_root)
        // 24 is_mmr_r30 (r == 30 for slots >= 2: hold dir, active, and inactive C)
        let num_sel = 25;
        let mut evals = vec![vec![GoldilocksField::ZERO; SPEND_N]; num_sel];
        for row in 0..SPEND_N {
            let slot = row / SPEND_STRIDE;
            let r = row % SPEND_STRIDE;
            if slot < 2 {
                if r == 0 {
                    evals[12][row] = GoldilocksField::ONE;
                } else if r <= 30 {
                    let round_idx = r - 1;
                    for lane in 0..POSEIDON2_WIDTH {
                        evals[lane][row] = poseidon2_round_constant(round_idx, lane);
                    }
                    if round_idx < 4 || round_idx >= 26 {
                        evals[13][row] = GoldilocksField::ONE;
                    } else {
                        evals[14][row] = GoldilocksField::ONE;
                    }
                }
            } else {
                // MMR slots 2..32
                if r == 0 {
                    evals[21][row] = GoldilocksField::ONE;
                } else if r <= 30 {
                    let round_idx = r - 1;
                    for lane in 0..POSEIDON2_WIDTH {
                        evals[lane][row] = poseidon2_round_constant(round_idx, lane);
                    }
                    if round_idx < 4 || round_idx >= 26 {
                        evals[13][row] = GoldilocksField::ONE;
                    } else {
                        evals[14][row] = GoldilocksField::ONE;
                    }
                } else {
                    evals[22][row] = GoldilocksField::ONE;
                }
                if r < 30 {
                    evals[19][row] = GoldilocksField::ONE;
                } else if r == 30 {
                    evals[24][row] = GoldilocksField::ONE;
                }
            }
            if row == 0 {
                evals[15][row] = GoldilocksField::ONE;
            }
            if row == 31 {
                evals[16][row] = GoldilocksField::ONE;
            }
            if row == 32 {
                evals[17][row] = GoldilocksField::ONE;
            }
            if row == 63 {
                evals[18][row] = GoldilocksField::ONE;
            }
            if slot >= 1 && slot < SPEND_SLOTS - 1 && r == 31 {
                evals[20][row] = GoldilocksField::ONE;
            }
            if row == SPEND_N - 1 {
                evals[23][row] = GoldilocksField::ONE;
            }
        }
        let d_len = SPEND_N * FRI_BLOWUP;
        let coeffs = interpolate_selectors(&evals, SPEND_N);
        let cosets = coset_eval_selectors(&coeffs, d_len);
        SpendSelectors { coeffs, cosets }
    })
}

fn spend_spec() -> crate::recursive::fri_verifier::StarkAirSpec {
    crate::recursive::fri_verifier::StarkAirSpec {
        trace_len: SPEND_N,
        num_cols: SPEND_W,
        num_quotient_chunks: 7,
        blinding_deg: 6,
        final_domain_len: 16,
        domain_tag: b"ProofCash_SPEND_STARK_v2",
    }
}

fn expected_input_balance(public: &SpendPublicInputs) -> Option<u64> {
    let mut sum_out: i128 = 0;
    for &v in &public.output_values {
        sum_out = sum_out.checked_add(v as i128)?;
    }
    let total = sum_out
        .checked_add(public.public_fee as i128)?
        .checked_add(public.net_delta as i128)?;
    if total < 0 || total > u64::MAX as i128 {
        None
    } else {
        Some(total as u64)
    }
}

fn compute_spend_public_binding(
    public: &SpendPublicInputs,
    output_limbs: &[[u64; 4]],
    proof_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(128 + public.output_values.len() * 40);
    buf.extend_from_slice(b"ProofCash_SPEND_PUB_v2");
    buf.extend_from_slice(&public.nullifier);
    buf.extend_from_slice(&public.state_root);
    buf.extend_from_slice(&(public.output_values.len() as u32).to_le_bytes());
    for (val, limbs) in public.output_values.iter().zip(output_limbs.iter()) {
        buf.extend_from_slice(&val.to_le_bytes());
        for l in limbs {
            buf.extend_from_slice(&l.to_le_bytes());
        }
    }
    buf.extend_from_slice(&public.public_fee.to_le_bytes());
    buf.extend_from_slice(&public.net_delta.to_le_bytes());
    buf.extend_from_slice(proof_nonce);
    blake3_digest(&buf)
}

struct SpendStateAir {
    nullifier_fields: [GoldilocksField; 4],
    input_val_limb0: GoldilocksField,
    input_val_limb1: GoldilocksField,
    check_state_root: bool,
    state_root_fields: [GoldilocksField; 4],
}

impl StarkAirEvaluator for SpendStateAir {
    fn eval_combined_constraints(
        &self,
        cur: &[GoldilocksExt2],
        next: &[GoldilocksExt2],
        sel: &[GoldilocksExt2],
        _point: GoldilocksExt2,
        _subgroup_gen: GoldilocksField,
        alpha: GoldilocksExt2,
    ) -> GoldilocksExt2 {
        let mut acc = GoldilocksExt2::ZERO;
        let mut a_pow = GoldilocksExt2::ONE;
        let mut push = |res: GoldilocksExt2| {
            acc = acc.add(a_pow.mul(res));
            a_pow = a_pow.mul(alpha);
        };

        let one = GoldilocksExt2::ONE;
        let cap_msg = GoldilocksExt2::from_base(GoldilocksField::new(CAP_MSG_TAG));
        let cap_msg_len = GoldilocksExt2::from_base(GoldilocksField::new(64));
        let cap_node = GoldilocksExt2::from_base(GoldilocksField::new(POSEIDON2_NODE_TAG));
        let cap_node_len = GoldilocksExt2::from_base(GoldilocksField::new(8));

        let cur_active = cur[29];
        let next_dir = next[28];
        let next_active = next[29];

        // 1. S-box consistency on S7 columns:
        // Always enforced in slots 0..2 and on active MMR slots (inactive slots still store sbox(S)).
        for j in 0..POSEIDON2_WIDTH {
            let s7 = cur[j].add(sel[j]).sbox();
            push(cur[12 + j].sub(s7));
        }

        // 2. Initial external MDS for Slots 0 and 1
        let cur_s: [GoldilocksExt2; 12] = cur[0..12].try_into().unwrap();
        let init_mds = ext_mds_12(&cur_s);
        let is_init = sel[12];
        for j in 0..POSEIDON2_WIDTH {
            push(is_init.mul(next[j].sub(init_mds[j])));
        }

        // 3. External full rounds (slots 0..2 unconditional; slots 2..32 gated by active bit)
        let s7_arr: [GoldilocksExt2; 12] = cur[12..24].try_into().unwrap();
        let after_ext = ext_mds_12(&s7_arr);
        let is_ext_gated = sel[13].mul(cur_active);
        for j in 0..POSEIDON2_WIDTH {
            push(is_ext_gated.mul(next[j].sub(after_ext[j])));
        }

        // 4. Internal partial rounds (gated by active bit; active == 1 for slots 0 and 1)
        let mut int_in = cur_s;
        int_in[0] = cur[12];
        let after_int = int_mds_12(&int_in);
        let is_int_gated = sel[14].mul(cur_active);
        for j in 0..POSEIDON2_WIDTH {
            push(is_int_gated.mul(next[j].sub(after_int[j])));
        }

        // 5. Slot 0 start (row 0): Nullifier domain & private leaf_index bounds
        let is_row0 = sel[15];
        push(is_row0.mul(cur_active.sub(one)));
        for j in 6..10 {
            push(is_row0.mul(cur[j]));
        }
        push(is_row0.mul(cur[10].sub(cap_msg)));
        push(is_row0.mul(cur[11].sub(cap_msg_len)));

        // 6. Slot 0 end (row 31): Output MUST equal public nullifier
        let is_row31 = sel[16];
        for j in 0..4 {
            push(is_row31.mul(cur[j].sub(GoldilocksExt2::from_base(self.nullifier_fields[j]))));
        }

        // 7. Slot 1 start (row 32): Note commitment input bound strictly to public value conservation
        let is_row32 = sel[17];
        push(is_row32.mul(cur_active.sub(one)));
        push(is_row32.mul(cur[0].sub(GoldilocksExt2::from_base(self.input_val_limb0))));
        push(is_row32.mul(cur[1].sub(GoldilocksExt2::from_base(self.input_val_limb1))));
        push(is_row32.mul(cur[2]));
        push(is_row32.mul(cur[3]));
        push(is_row32.mul(cur[4]));
        push(is_row32.mul(cur[10].sub(cap_msg)));
        push(is_row32.mul(cur[11].sub(cap_msg_len)));

        // 8. Slot 1 end (row 63): Copy H_leaf = S[0..4] into carried hash C[0..4]
        let is_row63 = sel[18];
        for j in 0..4 {
            push(is_row63.mul(cur[24 + j].sub(cur[j])));
        }

        // 9. Inside every MMR slot (r in 0..30): hold C[0..4], dir, active constant;
        //    at r == 30 -> 31: hold dir, active constant, and C[0..4] unchanged when inactive.
        let is_slot_carry = sel[19];
        for j in 24..30 {
            push(is_slot_carry.mul(next[j].sub(cur[j])));
        }
        let is_mmr_r30 = sel[24];
        push(is_mmr_r30.mul(next[28].sub(cur[28])));
        push(is_mmr_r30.mul(next[29].sub(cur[29])));
        let is_r30_inactive = is_mmr_r30.mul(one.sub(cur_active));
        for j in 24..28 {
            push(is_r30_inactive.mul(next[j].sub(cur[j])));
        }

        // 10. MMR slot start (r == 0 for slots 2..32): boolean checks + active initial MDS
        let is_mmr_init = sel[21];
        push(is_mmr_init.mul(cur[28].mul(cur[28].sub(one))));
        push(is_mmr_init.mul(cur_active.mul(cur_active.sub(one))));
        let mmr_init_gate = is_mmr_init.mul(cur_active);
        for j in 0..POSEIDON2_WIDTH {
            push(mmr_init_gate.mul(next[j].sub(init_mds[j])));
        }

        // 11. Slot transition (r == 31 for slots 1..31 -> next slot start)
        let is_trans = sel[20];
        // If next_active == 1: bind carried hash C[0..4] into left or right half based on next_dir
        let active_left = is_trans.mul(next_active).mul(one.sub(next_dir));
        let active_right = is_trans.mul(next_active).mul(next_dir);
        let active_any = is_trans.mul(next_active);
        let inactive_any = is_trans.mul(one.sub(next_active));
        for j in 0..4 {
            push(active_left.mul(next[j].sub(cur[24 + j])));
            push(active_right.mul(next[4 + j].sub(cur[24 + j])));
            push(inactive_any.mul(next[24 + j].sub(cur[24 + j])));
        }
        push(active_any.mul(next[8]));
        push(active_any.mul(next[9]));
        push(active_any.mul(next[10].sub(cap_node)));
        push(active_any.mul(next[11].sub(cap_node_len)));

        // 12. MMR slot end (r == 31 for slots 2..32): if active == 1, update C[0..4] = S[0..4]
        let is_mmr_end = sel[22].mul(cur_active);
        for j in 0..4 {
            push(is_mmr_end.mul(cur[24 + j].sub(cur[j])));
        }

        // 13. Final row (row 1023): bind carried hash C[0..4] == public.state_root
        if self.check_state_root {
            let is_final = sel[23];
            for j in 0..4 {
                push(
                    is_final
                        .mul(cur[24 + j].sub(GoldilocksExt2::from_base(self.state_root_fields[j]))),
                );
            }
        }

        acc
    }
}

fn fill_spend_slot(
    cols: &mut [Vec<GoldilocksField>],
    start_row: usize,
    init_state: [GoldilocksField; POSEIDON2_WIDTH],
    carry_in: [GoldilocksField; 4],
    dir: GoldilocksField,
    active: GoldilocksField,
    update_carry_from_output: bool,
) -> [GoldilocksField; 4] {
    let mut state = init_state;
    // Row `start_row`: initial state before external MDS
    for j in 0..POSEIDON2_WIDTH {
        cols[j][start_row] = state[j];
        cols[12 + j][start_row] = state[j].sbox();
    }
    for j in 0..4 {
        cols[24 + j][start_row] = carry_in[j];
    }
    cols[28][start_row] = dir;
    cols[29][start_row] = active;

    apply_external_mds_12(&mut state);
    for round_idx in 0..30usize {
        let row = start_row + 1 + round_idx;
        for j in 0..POSEIDON2_WIDTH {
            cols[j][row] = state[j];
            let rc = poseidon2_round_constant(round_idx, j);
            cols[12 + j][row] = state[j].add(rc).sbox();
        }
        for j in 0..4 {
            cols[24 + j][row] = carry_in[j];
        }
        cols[28][row] = dir;
        cols[29][row] = active;

        if round_idx < 4 || round_idx >= 26 {
            for j in 0..POSEIDON2_WIDTH {
                state[j] = cols[12 + j][row];
            }
            apply_external_mds_12(&mut state);
        } else {
            state[0] = cols[12][row];
            apply_internal_mds_12(&mut state);
        }
    }
    let out_row = start_row + 31;
    let out_fields = [state[0], state[1], state[2], state[3]];
    let carry_out = if update_carry_from_output {
        out_fields
    } else {
        carry_in
    };
    for j in 0..POSEIDON2_WIDTH {
        cols[j][out_row] = state[j];
        cols[12 + j][out_row] = state[j].sbox();
    }
    for j in 0..4 {
        cols[24 + j][out_row] = carry_out[j];
    }
    cols[28][out_row] = dir;
    cols[29][out_row] = active;
    carry_out
}

pub struct ShieldedSpendAir;

impl ShieldedSpendAir {
    pub const MAX_CONSTRAINTS: usize = 7450;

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

    /// Proves a shielded spend witness using a witness-committed zero-knowledge DEEP-FRI STARK.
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

        let input_val = witness.input_value;
        let mut val_bytes = [0u8; 32];
        val_bytes[0..8].copy_from_slice(&input_val.to_le_bytes());
        let val_limbs = pack_32_bytes_injective(&val_bytes);

        let mut cols = vec![vec![GoldilocksField::ZERO; SPEND_N]; SPEND_W];

        // Slot 0: Nullifier = goldilocks_hash(secret_key, leaf_index_le)
        let mut idx_bytes = [0u8; 32];
        idx_bytes[0..8].copy_from_slice(&witness.leaf_index.to_le_bytes());
        let s0 = goldilocks_hash_initial_state(&witness.secret_key, &idx_bytes);
        let _ = fill_spend_slot(
            &mut cols,
            0,
            s0,
            [GoldilocksField::ZERO; 4],
            GoldilocksField::ZERO,
            GoldilocksField::ONE,
            false,
        );

        // Slot 1: Note commitment = goldilocks_hash(input_value_le, blinding_r)
        let s1 = goldilocks_hash_initial_state(&val_bytes, &witness.blinding_r);
        let mut cur_hash_fields = fill_spend_slot(
            &mut cols,
            32,
            s1,
            [GoldilocksField::ZERO; 4],
            GoldilocksField::ZERO,
            GoldilocksField::ONE,
            true,
        );

        // Slots 2..32: Up to 30 native Poseidon2 MMR path steps
        for level in 0..SPEND_MAX_MMR_DEPTH {
            let start_row = (2 + level) * SPEND_STRIDE;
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
                let dir_fe = if is_right {
                    GoldilocksField::ONE
                } else {
                    GoldilocksField::ZERO
                };
                cur_hash_fields =
                    fill_spend_slot(&mut cols, start_row, init, cur_hash_fields, dir_fe, GoldilocksField::ONE, true);
            } else {
                // Inactive pass-through slot carrying `cur_hash_fields` unchanged
                for r in 0..SPEND_STRIDE {
                    let row = start_row + r;
                    if (1..=30).contains(&r) {
                        let round_idx = r - 1;
                        for j in 0..POSEIDON2_WIDTH {
                            cols[12 + j][row] = poseidon2_round_constant(round_idx, j).sbox();
                        }
                    }
                    for j in 0..4 {
                        cols[24 + j][row] = cur_hash_fields[j];
                    }
                    cols[28][row] = GoldilocksField::ZERO;
                    cols[29][row] = GoldilocksField::ZERO;
                }
            }
        }

        let output_limbs_u64: Vec<[u64; 4]> = witness
            .output_limbs
            .iter()
            .map(|arr| [arr[0].0, arr[1].0, arr[2].0, arr[3].0])
            .collect();

        let proof_nonce = blake3_digest(
            &[
                b"ProofCash_SPEND_NONCE_v2".as_slice(),
                &witness.blinding_r,
                &public.nullifier,
            ]
            .concat(),
        );
        let pub_binding = compute_spend_public_binding(public, &output_limbs_u64, &proof_nonce);
        let blind_seed = blake3_digest(
            &[
                b"ProofCash_SPEND_BLIND_v2".as_slice(),
                &witness.blinding_r,
                &witness.secret_key,
                &pub_binding,
            ]
            .concat(),
        );

        let air = SpendStateAir {
            nullifier_fields,
            input_val_limb0: val_limbs[0],
            input_val_limb1: val_limbs[1],
            check_state_root: public.state_root != [0u8; 32],
            state_root_fields,
        };
        let sel = spend_selectors();
        let fri_proof = deep_stark_prove(
            &spend_spec(),
            &cols,
            &sel.cosets,
            &air,
            &pub_binding,
            &blind_seed,
        );

        Ok(ZkTransactionProof {
            public_inputs: public.clone(),
            output_limbs: output_limbs_u64,
            proof_nonce,
            fri_proof,
        })
    }

    /// Verifies a deserialized `ZkTransactionProof` strictly against DEEP-STARK AIR identities,
    /// value conservation, 16-bit non-wrapping range checks, nullifier derivation, and MMR root binding.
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

        let pub_binding = compute_spend_public_binding(
            &proof.public_inputs,
            &proof.output_limbs,
            &proof.proof_nonce,
        );
        let air = SpendStateAir {
            nullifier_fields,
            input_val_limb0: val_limbs[0],
            input_val_limb1: val_limbs[1],
            check_state_root: proof.public_inputs.state_root != [0u8; 32],
            state_root_fields,
        };
        let sel = spend_selectors();
        deep_stark_verify(
            &spend_spec(),
            &sel.coeffs,
            &air,
            &pub_binding,
            &proof.fri_proof,
        )
    }

    /// Helper computing a note leaf commitment matching Slot 1 of `SpendStateAir`.
    pub fn compute_note_commitment(value: u64, blinding_r: &[u8; 32]) -> [u8; 32] {
        let mut val_bytes = [0u8; 32];
        val_bytes[0..8].copy_from_slice(&value.to_le_bytes());
        goldilocks_hash(&val_bytes, blinding_r)
    }

    /// Sanity helper returning `limbs4_to_bytes32(poseidon2_compress_fields(l, r))`.
    #[allow(dead_code)]
    fn _compress_pair(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
        limbs4_to_bytes32(&poseidon2_compress_fields(
            &bytes32_to_limbs4_mod(l),
            &bytes32_to_limbs4_mod(r),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proofcash_core::MerkleMountainRange;

    #[test]
    fn test_valid_spend_constraints() {
        let sk = [0x55u8; 32];
        let idx = 42u64;
        let mut idx_bytes = [0u8; 32];
        idx_bytes[0..8].copy_from_slice(&idx.to_le_bytes());
        let nullifier = goldilocks_hash(&sk, &idx_bytes);

        let witness = SpendWitness {
            secret_key: sk,
            leaf_index: idx,
            input_value: 100,
            blinding_r: [0u8; 32],
            mmr_path: vec![],
            mmr_dirs: vec![],
            output_limbs: vec![[
                GoldilocksField::new(90),
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
            ]],
        };

        let public = SpendPublicInputs {
            nullifier,
            state_root: [0u8; 32],
            output_values: vec![90],
            public_fee: 10,
            net_delta: 0,
        };

        let residuals = ShieldedSpendAir::evaluate_constraints(&witness, &public);
        for r in residuals {
            assert_eq!(r, GoldilocksField::ZERO);
        }
    }

    #[test]
    fn test_inflation_counterfeit_fails() {
        let sk = [0x55u8; 32];
        let idx = 42u64;
        let mut idx_bytes = [0u8; 32];
        idx_bytes[0..8].copy_from_slice(&idx.to_le_bytes());
        let nullifier = goldilocks_hash(&sk, &idx_bytes);

        let witness = SpendWitness {
            secret_key: sk,
            leaf_index: idx,
            input_value: 100,
            blinding_r: [0u8; 32],
            mmr_path: vec![],
            mmr_dirs: vec![],
            output_limbs: vec![[
                GoldilocksField::new(500),
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
            ]],
        };

        let public = SpendPublicInputs {
            nullifier,
            state_root: [0u8; 32],
            output_values: vec![500],
            public_fee: 10,
            net_delta: 0,
        };

        let residuals = ShieldedSpendAir::evaluate_constraints(&witness, &public);
        assert_eq!(residuals[1], GoldilocksField::ONE);
    }

    #[test]
    fn test_full_mmr_bound_spend_stark_proves_and_rejects_forgery() {
        let mut mmr = MerkleMountainRange::new();
        let sk = [0x7Au8; 32];
        let blinding_r = [0x3Bu8; 32];
        let input_value = 1000u64;

        // Populate MMR with decoy leaves and our real note commitment at pos = 2
        mmr.append([0x11u8; 32]);
        mmr.append([0x22u8; 32]);
        let our_leaf = ShieldedSpendAir::compute_note_commitment(input_value, &blinding_r);
        mmr.append(our_leaf);
        mmr.append([0x44u8; 32]);
        mmr.append([0x55u8; 32]);

        let state_root = mmr.root();
        let (mmr_path, mmr_dirs) = mmr.proof_for_leaf(2).unwrap();
        let mut idx_bytes = [0u8; 32];
        idx_bytes[0..8].copy_from_slice(&2u64.to_le_bytes());
        let nullifier = goldilocks_hash(&sk, &idx_bytes);

        let witness = SpendWitness {
            secret_key: sk,
            leaf_index: 2,
            input_value,
            blinding_r,
            mmr_path,
            mmr_dirs,
            output_limbs: vec![[
                GoldilocksField::new(900),
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
            ]],
        };
        let public = SpendPublicInputs {
            nullifier,
            state_root,
            output_values: vec![900],
            public_fee: 100,
            net_delta: 0,
        };

        let zk = ShieldedSpendAir::prove_transaction(&witness, &public).unwrap();
        let encoded_len = bincode::serialize(&zk).unwrap().len();
        eprintln!("Spend STARK proof size: {} bytes", encoded_len);
        assert!(
            encoded_len <= RecursiveFriVerifier::MAX_PROOF_SIZE_BYTES,
            "Spend STARK size {} exceeded 48 KB",
            encoded_len
        );
        assert!(ShieldedSpendAir::verify_transaction_proof(&zk));

        // 1. Mutating output value must fail verification
        let mut forged_val = zk.clone();
        forged_val.public_inputs.output_values[0] = 950;
        forged_val.output_limbs[0][0] = 950;
        assert!(!ShieldedSpendAir::verify_transaction_proof(&forged_val));

        // 2. Mutating state_root must fail verification
        let mut forged_root = zk.clone();
        forged_root.public_inputs.state_root[0] ^= 1;
        assert!(!ShieldedSpendAir::verify_transaction_proof(&forged_root));

        // 3. Mutating nullifier must fail verification
        let mut forged_null = zk.clone();
        forged_null.public_inputs.nullifier[0] ^= 1;
        assert!(!ShieldedSpendAir::verify_transaction_proof(&forged_null));

        // 4. Attempting to prove a non-existent coin against `state_root` must fail proving
        let mut fake_witness = witness.clone();
        fake_witness.input_value = 9999;
        let fake_public = SpendPublicInputs {
            nullifier,
            state_root,
            output_values: vec![9899],
            public_fee: 100,
            net_delta: 0,
        };
        assert!(ShieldedSpendAir::prove_transaction(&fake_witness, &fake_public).is_err());
    }
}
