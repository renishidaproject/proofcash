//! Zero-Knowledge DEEP-FRI STARK Engine & Recursive Block State Prover/Verifier
//!
//! Implements a genuine witness-committed Reed-Solomon DEEP-FRI STARK over:
//! - Base field: Goldilocks `F_p` (`p = 2^64 - 2^32 + 1`)
//! - Extension field: Quadratic extension `E = F_p[X]/(X^2 - 7)` (~128-bit OOD security)
//! - Coset domain evaluation with zero-knowledge trace blinding `R(X) * Z_H(X)`
//! - Algebraic out-of-domain (DEEP) quotient & boundary evaluation check over `E`
//! - Deduplicated canonical Blake3 Merkle multi-proofs & 16-bit PoW query grinding

use proofcash_crypto::blake3_digest;
use proofcash_crypto::poseidon2::{
    apply_external_mds_12, goldilocks_hash_initial_state, limbs4_to_bytes32,
    pack_32_bytes_injective, poseidon2_round_constant, GOLDILOCKS_ORDER, POSEIDON2_WIDTH,
};
use proofcash_crypto::{GoldilocksExt2, GoldilocksField};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

pub const FRI_BLOWUP: usize = 8;
pub const FRI_NUM_QUERIES: usize = 18;
pub const FRI_POW_BITS: u32 = 16;
pub const COSET_OFFSET: u64 = 7;

/// Authenticated Merkle sibling pair opening (kept public for structural inspection & diagnostics)
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FriLayerOpening {
    pub pair_index: usize,
    pub eval_pos: u64,
    pub eval_neg: u64,
    pub merkle_path: Vec<[u8; 32]>,
}

/// Complete query opening record per sampled FRI query
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FriQueryOpening {
    pub initial_pos: usize,
    pub trace_pair: (Vec<u64>, Vec<u64>),
    pub quotient_pair: (Vec<[u64; 2]>, Vec<[u64; 2]>),
    pub layer_evals: Vec<([u64; 2], [u64; 2])>,
    pub layer_openings: Vec<FriLayerOpening>,
}

/// Witness-committed DEEP-FRI STARK proof payload (< 48 KB)
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecursiveProofPayload {
    /// Domain / AIR trace binding commitments: `[public_binding, trace_root, quotient_root]`
    pub trace_commitments: Vec<[u8; 32]>,
    /// Out-of-domain evaluations at `z` and `g*z` in `GoldilocksExt2`:
    /// concatenated `(T(z), T(g*z), Q(z))` pairs `[c0, c1]`
    pub ood_trace_evals: Vec<[u64; 2]>,
    pub ood_trace_next_evals: Vec<[u64; 2]>,
    pub ood_quotient_evals: Vec<[u64; 2]>,
    /// Deduplicated Merkle multi-proofs for trace leaves and quotient leaves
    pub trace_multiproof: Vec<[u8; 32]>,
    pub quotient_multiproof: Vec<[u8; 32]>,
    /// Merkle roots of folded FRI layers (`D/2 -> ... -> final_domain`)
    pub fri_layer_roots: Vec<[u8; 32]>,
    /// Deduplicated Merkle multi-proof for each FRI layer
    pub fri_multiproofs: Vec<Vec<[u8; 32]>>,
    /// Sampled query payloads (including trace pair, quotient pair, and FRI pair evaluations)
    pub queries: Vec<FriQueryOpening>,
    /// Final low-degree polynomial coefficients encoded as interleaved `(c0, c1)` pairs
    pub final_poly_coeffs: Vec<u64>,
    /// 16-bit Fiat-Shamir PoW grinding nonce
    pub pow_nonce: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct StarkAirSpec {
    pub trace_len: usize,
    pub num_cols: usize,
    pub num_quotient_chunks: usize,
    pub blinding_deg: usize,
    pub final_domain_len: usize,
    pub domain_tag: &'static [u8],
}

pub(crate) trait StarkAirEvaluator {
    /// Evaluates batched algebraic AIR constraints `(sum alpha^m * C_m(cur, next, selectors, x, g))`
    /// plus domain-boundary checks combined deterministically with `alpha`.
    fn eval_combined_constraints(
        &self,
        cur: &[GoldilocksExt2],
        next: &[GoldilocksExt2],
        selectors: &[GoldilocksExt2],
        point: GoldilocksExt2,
        subgroup_gen: GoldilocksField,
        alpha: GoldilocksExt2,
    ) -> GoldilocksExt2;
}

#[inline]
pub(crate) fn domain_generator(size: usize) -> GoldilocksField {
    debug_assert!(size.is_power_of_two() && size >= 1);
    let exp = (GOLDILOCKS_ORDER - 1) / (size as u64);
    GoldilocksField::TWO_ADIC_GENERATOR.pow(exp)
}

pub(crate) fn ntt_base(buf: &mut [GoldilocksField], omega: GoldilocksField) {
    let n = buf.len();
    debug_assert!(n.is_power_of_two());
    let log_n = n.trailing_zeros() as usize;
    for i in 0..n {
        let j = i.reverse_bits() >> (usize::BITS as usize - log_n);
        if i < j {
            buf.swap(i, j);
        }
    }
    let mut half = 1usize;
    while half < n {
        let step = half << 1;
        let w_step = omega.pow((n / step) as u64);
        for start in (0..n).step_by(step) {
            let mut w = GoldilocksField::ONE;
            for k in 0..half {
                let u = buf[start + k];
                let v = buf[start + k + half].mul(w);
                buf[start + k] = u.add(v);
                buf[start + k + half] = u.sub(v);
                w = w.mul(w_step);
            }
        }
        half = step;
    }
}

pub(crate) fn intt_base(buf: &mut [GoldilocksField], omega: GoldilocksField) {
    let n = buf.len();
    ntt_base(buf, omega.inv());
    let inv_n = GoldilocksField::new(n as u64).inv();
    for x in buf.iter_mut() {
        *x = x.mul(inv_n);
    }
}

pub(crate) fn ntt_ext(buf: &mut [GoldilocksExt2], omega: GoldilocksField) {
    let n = buf.len();
    debug_assert!(n.is_power_of_two());
    let log_n = n.trailing_zeros() as usize;
    for i in 0..n {
        let j = i.reverse_bits() >> (usize::BITS as usize - log_n);
        if i < j {
            buf.swap(i, j);
        }
    }
    let mut half = 1usize;
    while half < n {
        let step = half << 1;
        let w_step = omega.pow((n / step) as u64);
        for start in (0..n).step_by(step) {
            let mut w = GoldilocksField::ONE;
            for k in 0..half {
                let u = buf[start + k];
                let v = buf[start + k + half].mul_base(w);
                buf[start + k] = u.add(v);
                buf[start + k + half] = u.sub(v);
                w = w.mul(w_step);
            }
        }
        half = step;
    }
}

pub(crate) fn intt_ext(buf: &mut [GoldilocksExt2], omega: GoldilocksField) {
    let n = buf.len();
    ntt_ext(buf, omega.inv());
    let inv_n = GoldilocksField::new(n as u64).inv();
    for x in buf.iter_mut() {
        *x = x.mul_base(inv_n);
    }
}

pub(crate) fn coset_eval_base(
    coeffs: &[GoldilocksField],
    offset: GoldilocksField,
    d_len: usize,
) -> Vec<GoldilocksField> {
    let mut buf = vec![GoldilocksField::ZERO; d_len];
    let mut off_pow = GoldilocksField::ONE;
    for (i, c) in coeffs.iter().enumerate() {
        buf[i] = c.mul(off_pow);
        off_pow = off_pow.mul(offset);
    }
    let w = domain_generator(d_len);
    ntt_base(&mut buf, w);
    buf
}

pub(crate) fn coset_eval_ext(
    coeffs: &[GoldilocksExt2],
    offset: GoldilocksField,
    d_len: usize,
) -> Vec<GoldilocksExt2> {
    let mut buf = vec![GoldilocksExt2::ZERO; d_len];
    let mut off_pow = GoldilocksField::ONE;
    for (i, c) in coeffs.iter().enumerate() {
        buf[i] = c.mul_base(off_pow);
        off_pow = off_pow.mul(offset);
    }
    let w = domain_generator(d_len);
    ntt_ext(&mut buf, w);
    buf
}

pub(crate) fn coset_intt_ext(evals: &[GoldilocksExt2], offset: GoldilocksField) -> Vec<GoldilocksExt2> {
    let d_len = evals.len();
    let mut buf = evals.to_vec();
    let w = domain_generator(d_len);
    intt_ext(&mut buf, w);
    let inv_off = offset.inv();
    let mut inv_pow = GoldilocksField::ONE;
    for c in buf.iter_mut() {
        *c = c.mul_base(inv_pow);
        inv_pow = inv_pow.mul(inv_off);
    }
    buf
}

pub(crate) fn eval_base_poly_at_ext(coeffs: &[GoldilocksField], x: GoldilocksExt2) -> GoldilocksExt2 {
    let mut acc = GoldilocksExt2::ZERO;
    for c in coeffs.iter().rev() {
        acc = acc.mul(x).add(GoldilocksExt2::from_base(*c));
    }
    acc
}

pub(crate) fn eval_ext_poly(coeffs: &[GoldilocksExt2], x: GoldilocksExt2) -> GoldilocksExt2 {
    let mut acc = GoldilocksExt2::ZERO;
    for c in coeffs.iter().rev() {
        acc = acc.mul(x).add(*c);
    }
    acc
}

fn hash_merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[0..32].copy_from_slice(left);
    buf[32..64].copy_from_slice(right);
    blake3_digest(&buf)
}

fn build_merkle_levels(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    debug_assert!(leaves.len().is_power_of_two() && !leaves.is_empty());
    let mut levels = Vec::new();
    let mut cur = leaves.to_vec();
    levels.push(cur.clone());
    while cur.len() > 1 {
        let mut next = Vec::with_capacity(cur.len() / 2);
        for pair in cur.chunks_exact(2) {
            next.push(hash_merkle_node(&pair[0], &pair[1]));
        }
        cur = next;
        levels.push(cur.clone());
    }
    levels
}

fn open_merkle_multiproof(levels: &[Vec<[u8; 32]>], sorted_unique_indices: &[usize]) -> Vec<[u8; 32]> {
    let depth = levels.len() - 1;
    let mut active = sorted_unique_indices.to_vec();
    let mut siblings = Vec::new();
    for lvl in 0..depth {
        let mut next_active = Vec::with_capacity(active.len());
        let mut i = 0;
        while i < active.len() {
            let idx = active[i];
            let sib = idx ^ 1;
            if (idx & 1 == 0) && i + 1 < active.len() && active[i + 1] == sib {
                next_active.push(idx >> 1);
                i += 2;
            } else {
                siblings.push(levels[lvl][sib]);
                next_active.push(idx >> 1);
                i += 1;
            }
        }
        next_active.dedup();
        active = next_active;
    }
    siblings
}

fn verify_merkle_multiproof(
    num_leaves: usize,
    sorted_unique_leaf_hashes: &[(usize, [u8; 32])],
    proof_hashes: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    if !num_leaves.is_power_of_two() || sorted_unique_leaf_hashes.is_empty() {
        return false;
    }
    let depth = num_leaves.trailing_zeros() as usize;
    let mut current: Vec<(usize, [u8; 32])> = sorted_unique_leaf_hashes.to_vec();
    for w in current.windows(2) {
        if w[0].0 >= w[1].0 || w[1].0 >= num_leaves {
            return false;
        }
    }
    if current[0].0 >= num_leaves {
        return false;
    }
    let mut cursor = 0usize;
    for _lvl in 0..depth {
        let mut next = Vec::with_capacity(current.len());
        let mut i = 0;
        while i < current.len() {
            let (idx, h) = current[i];
            let sib = idx ^ 1;
            if (idx & 1 == 0) && i + 1 < current.len() && current[i + 1].0 == sib {
                next.push((idx >> 1, hash_merkle_node(&h, &current[i + 1].1)));
                i += 2;
            } else {
                let Some(&sib_hash) = proof_hashes.get(cursor) else {
                    return false;
                };
                cursor += 1;
                let combined = if idx & 1 == 0 {
                    hash_merkle_node(&h, &sib_hash)
                } else {
                    hash_merkle_node(&sib_hash, &h)
                };
                next.push((idx >> 1, combined));
                i += 1;
            }
        }
        current = next;
    }
    cursor == proof_hashes.len() && current.len() == 1 && current[0] == (0, *expected_root)
}

fn hash_trace_pair_leaf(pos_row: &[GoldilocksField], neg_row: &[GoldilocksField]) -> [u8; 32] {
    let mut buf = Vec::with_capacity((pos_row.len() + neg_row.len()) * 8 + 4);
    buf.extend_from_slice(b"TRCP");
    for v in pos_row {
        buf.extend_from_slice(&v.0.to_le_bytes());
    }
    for v in neg_row {
        buf.extend_from_slice(&v.0.to_le_bytes());
    }
    blake3_digest(&buf)
}

fn hash_ext_pair_leaf(pos_vals: &[GoldilocksExt2], neg_vals: &[GoldilocksExt2]) -> [u8; 32] {
    let mut buf = Vec::with_capacity((pos_vals.len() + neg_vals.len()) * 16 + 4);
    buf.extend_from_slice(b"EXTP");
    for v in pos_vals {
        buf.extend_from_slice(&v.0.0.to_le_bytes());
        buf.extend_from_slice(&v.1.0.to_le_bytes());
    }
    for v in neg_vals {
        buf.extend_from_slice(&v.0.0.to_le_bytes());
        buf.extend_from_slice(&v.1.0.to_le_bytes());
    }
    blake3_digest(&buf)
}

#[inline]
fn hash_fri_pair_leaf(f_pos: GoldilocksExt2, f_neg: GoldilocksExt2) -> [u8; 32] {
    let mut buf = [0u8; 32];
    buf[0..8].copy_from_slice(&f_pos.0.0.to_le_bytes());
    buf[8..16].copy_from_slice(&f_pos.1.0.to_le_bytes());
    buf[16..24].copy_from_slice(&f_neg.0.0.to_le_bytes());
    buf[24..32].copy_from_slice(&f_neg.1.0.to_le_bytes());
    blake3_digest(&buf)
}

struct Transcript {
    state: [u8; 32],
}

impl Transcript {
    fn new(domain_tag: &[u8], public_binding: &[u8; 32]) -> Self {
        let mut init = Vec::with_capacity(domain_tag.len() + 32);
        init.extend_from_slice(domain_tag);
        init.extend_from_slice(public_binding);
        Self {
            state: blake3_digest(&init),
        }
    }

    fn absorb_bytes(&mut self, tag: &[u8], data: &[u8]) {
        let mut buf = Vec::with_capacity(32 + tag.len() + data.len());
        buf.extend_from_slice(&self.state);
        buf.extend_from_slice(tag);
        buf.extend_from_slice(data);
        self.state = blake3_digest(&buf);
    }

    fn absorb_ext_slice(&mut self, tag: &[u8], vals: &[GoldilocksExt2]) {
        let mut buf = Vec::with_capacity(32 + tag.len() + vals.len() * 16);
        buf.extend_from_slice(&self.state);
        buf.extend_from_slice(tag);
        for v in vals {
            buf.extend_from_slice(&v.0.0.to_le_bytes());
            buf.extend_from_slice(&v.1.0.to_le_bytes());
        }
        self.state = blake3_digest(&buf);
    }

    fn squeeze_ext(&mut self, label: &[u8]) -> GoldilocksExt2 {
        let mut buf = Vec::with_capacity(32 + label.len());
        buf.extend_from_slice(&self.state);
        buf.extend_from_slice(label);
        self.state = blake3_digest(&buf);
        let c0 = GoldilocksField::new(u64::from_le_bytes(self.state[0..8].try_into().unwrap()));
        let mut buf2 = [0u8; 33];
        buf2[0..32].copy_from_slice(&self.state);
        buf2[32] = 0xA5;
        let next = blake3_digest(&buf2);
        let mut c1 = GoldilocksField::new(u64::from_le_bytes(next[0..8].try_into().unwrap()));
        if c1.0 == 0 {
            c1 = GoldilocksField::ONE;
        }
        GoldilocksExt2(c0, c1)
    }

    fn check_pow(&self, pow_nonce: u64) -> bool {
        let mut buf = [0u8; 40];
        buf[0..32].copy_from_slice(&self.state);
        buf[32..40].copy_from_slice(&pow_nonce.to_le_bytes());
        let h = blake3_digest(&buf);
        u32::from_be_bytes(h[0..4].try_into().unwrap()).leading_zeros() >= FRI_POW_BITS
    }

    fn grind_pow(&self) -> u64 {
        let mut nonce = 0u64;
        while !self.check_pow(nonce) {
            nonce += 1;
        }
        nonce
    }

    fn squeeze_query_indices(&mut self, pow_nonce: u64, num_pairs: usize, count: usize) -> Vec<usize> {
        let mut buf = [0u8; 40];
        buf[0..32].copy_from_slice(&self.state);
        buf[32..40].copy_from_slice(&pow_nonce.to_le_bytes());
        let mut seed = blake3_digest(&buf);
        let mut selected = Vec::with_capacity(count);
        let mut counter = 0u64;
        while selected.len() < count {
            let mut msg = [0u8; 40];
            msg[0..32].copy_from_slice(&seed);
            msg[32..40].copy_from_slice(&counter.to_le_bytes());
            seed = blake3_digest(&msg);
            for chunk in seed.chunks_exact(8) {
                if selected.len() == count {
                    break;
                }
                let candidate = (u64::from_le_bytes(chunk.try_into().unwrap()) as usize) % num_pairs;
                if !selected.contains(&candidate) {
                    selected.push(candidate);
                }
            }
            counter += 1;
        }
        selected
    }
}

#[inline]
fn fold_pair_ext(
    f_pos: GoldilocksExt2,
    f_neg: GoldilocksExt2,
    x: GoldilocksField,
    alpha: GoldilocksExt2,
) -> GoldilocksExt2 {
    let two_inv = GoldilocksField::new(2).inv();
    let f_even = f_pos.add(f_neg).mul_base(two_inv);
    let two_x_inv = GoldilocksField::new(2).mul(x).inv();
    let f_odd = f_pos.sub(f_neg).mul_base(two_x_inv);
    f_even.add(alpha.mul(f_odd))
}

pub(crate) fn interpolate_selectors(
    selector_evals: &[Vec<GoldilocksField>],
    n: usize,
) -> Vec<Vec<GoldilocksField>> {
    let g = domain_generator(n);
    selector_evals
        .iter()
        .map(|col| {
            let mut buf = col.clone();
            debug_assert_eq!(buf.len(), n);
            intt_base(&mut buf, g);
            buf
        })
        .collect()
}

pub(crate) fn coset_eval_selectors(
    selector_coeffs: &[Vec<GoldilocksField>],
    d_len: usize,
) -> Vec<Vec<GoldilocksField>> {
    let offset = GoldilocksField::new(COSET_OFFSET);
    selector_coeffs
        .iter()
        .map(|c| coset_eval_base(c, offset, d_len))
        .collect()
}

fn blind_column(
    coeffs_n: &[GoldilocksField],
    n: usize,
    blinding_deg: usize,
    blinding_seed: &[u8; 32],
    col_idx: usize,
) -> Vec<GoldilocksField> {
    let mut blinded = vec![GoldilocksField::ZERO; n + blinding_deg];
    for i in 0..n {
        blinded[i] = coeffs_n[i];
    }
    // Add R(X) * (X^N - 1) so P(g^i) on subgroup H is completely unchanged!
    for j in 0..blinding_deg {
        let mut msg = [0u8; 48];
        msg[0..32].copy_from_slice(blinding_seed);
        msg[32..40].copy_from_slice(&(col_idx as u64).to_le_bytes());
        msg[40..48].copy_from_slice(&(j as u64).to_le_bytes());
        let h = blake3_digest(&msg);
        let r = GoldilocksField::new(u64::from_le_bytes(h[0..8].try_into().unwrap()));
        blinded[j] = blinded[j].sub(r);
        blinded[n + j] = blinded[n + j].add(r);
    }
    blinded
}

pub(crate) fn deep_stark_prove<E: StarkAirEvaluator>(
    spec: &StarkAirSpec,
    trace_cols: &[Vec<GoldilocksField>],
    selector_cosets: &[Vec<GoldilocksField>],
    evaluator: &E,
    public_binding: &[u8; 32],
    blinding_seed: &[u8; 32],
) -> RecursiveProofPayload {
    let n = spec.trace_len;
    let w = spec.num_cols;
    let d_len = n * FRI_BLOWUP;
    let num_pairs = d_len / 2;
    let offset = GoldilocksField::new(COSET_OFFSET);
    let g = domain_generator(n);
    let w_coset = domain_generator(d_len);

    debug_assert_eq!(trace_cols.len(), w);

    // 1. Interpolate columns on H, apply zero-knowledge blinding R(X)*Z_H(X), evaluate on coset D
    let mut blinded_polys: Vec<Vec<GoldilocksField>> = Vec::with_capacity(w);
    let mut trace_cosets: Vec<Vec<GoldilocksField>> = Vec::with_capacity(w);
    for (col_idx, col) in trace_cols.iter().enumerate() {
        let mut coeffs = col.clone();
        intt_base(&mut coeffs, g);
        let b_poly = blind_column(&coeffs, n, spec.blinding_deg, blinding_seed, col_idx);
        let coset = coset_eval_base(&b_poly, offset, d_len);
        blinded_polys.push(b_poly);
        trace_cosets.push(coset);
    }

    // 2. Commit trace pair leaves on coset D (D/2 pair leaves)
    let mut trace_leaves = Vec::with_capacity(num_pairs);
    for i in 0..num_pairs {
        let mut pos_row = Vec::with_capacity(w);
        let mut neg_row = Vec::with_capacity(w);
        for c in &trace_cosets {
            pos_row.push(c[i]);
            neg_row.push(c[i + num_pairs]);
        }
        trace_leaves.push(hash_trace_pair_leaf(&pos_row, &neg_row));
    }
    let trace_tree = build_merkle_levels(&trace_leaves);
    let trace_root = *trace_tree.last().unwrap().first().unwrap();

    // 3. Fiat-Shamir: absorb public_binding + trace_root -> constraint batching alpha in E
    let mut transcript = Transcript::new(spec.domain_tag, public_binding);
    transcript.absorb_bytes(b"TRACE_ROOT", &trace_root);
    let alpha = transcript.squeeze_ext(b"ALPHA");

    // 4. Evaluate quotient polynomial Q(x) = CombinedConstraints(x) / Z_H(x) across coset D
    let mut q_evals = Vec::with_capacity(d_len);
    let mut x_k = offset;
    let mut cur_buf = vec![GoldilocksExt2::ZERO; w];
    let mut next_buf = vec![GoldilocksExt2::ZERO; w];
    let mut sel_buf = vec![GoldilocksExt2::ZERO; selector_cosets.len()];

    for k in 0..d_len {
        let next_k = (k + FRI_BLOWUP) % d_len;
        for j in 0..w {
            cur_buf[j] = GoldilocksExt2::from_base(trace_cosets[j][k]);
            next_buf[j] = GoldilocksExt2::from_base(trace_cosets[j][next_k]);
        }
        for s_idx in 0..selector_cosets.len() {
            sel_buf[s_idx] = GoldilocksExt2::from_base(selector_cosets[s_idx][k]);
        }
        let x_ext = GoldilocksExt2::from_base(x_k);
        let numerator =
            evaluator.eval_combined_constraints(&cur_buf, &next_buf, &sel_buf, x_ext, g, alpha);
        let z_h = x_k.pow(n as u64).sub(GoldilocksField::ONE);
        q_evals.push(numerator.mul_base(z_h.inv()));
        x_k = x_k.mul(w_coset);
    }

    // 5. Interpolate quotient poly on coset D & split into `num_quotient_chunks` chunks of degree < N
    let q_coeffs = coset_intt_ext(&q_evals, offset);
    let max_q_len = spec.num_quotient_chunks * n;
    for k in max_q_len..d_len {
        debug_assert_eq!(
            q_coeffs[k],
            GoldilocksExt2::ZERO,
            "Quotient polynomial degree exceeded {} chunks at coeff {}",
            spec.num_quotient_chunks,
            k
        );
    }
    let mut chunk_polys: Vec<Vec<GoldilocksExt2>> = Vec::with_capacity(spec.num_quotient_chunks);
    let mut chunk_cosets: Vec<Vec<GoldilocksExt2>> = Vec::with_capacity(spec.num_quotient_chunks);
    for m in 0..spec.num_quotient_chunks {
        let slice = &q_coeffs[m * n..(m + 1) * n];
        let mut poly = slice.to_vec();
        // Keep exact degree < N
        while poly.len() > 1 && *poly.last().unwrap() == GoldilocksExt2::ZERO {
            poly.pop();
        }
        chunk_cosets.push(coset_eval_ext(slice, offset, d_len));
        chunk_polys.push(poly);
    }

    let mut q_leaves = Vec::with_capacity(num_pairs);
    for i in 0..num_pairs {
        let mut pos_row = Vec::with_capacity(spec.num_quotient_chunks);
        let mut neg_row = Vec::with_capacity(spec.num_quotient_chunks);
        for c in &chunk_cosets {
            pos_row.push(c[i]);
            neg_row.push(c[i + num_pairs]);
        }
        q_leaves.push(hash_ext_pair_leaf(&pos_row, &neg_row));
    }
    let q_tree = build_merkle_levels(&q_leaves);
    let q_root = *q_tree.last().unwrap().first().unwrap();

    // 6. Draw DEEP OOD point z in E \ (H U D) (guaranteed since z.1 != 0 in GoldilocksExt2)
    transcript.absorb_bytes(b"QUOTIENT_ROOT", &q_root);
    let z = transcript.squeeze_ext(b"DEEP_Z");
    let gz = z.mul_base(g);

    let ood_trace: Vec<GoldilocksExt2> = blinded_polys
        .iter()
        .map(|p| eval_base_poly_at_ext(p, z))
        .collect();
    let ood_trace_next: Vec<GoldilocksExt2> = blinded_polys
        .iter()
        .map(|p| eval_base_poly_at_ext(p, gz))
        .collect();
    let ood_quotient: Vec<GoldilocksExt2> = chunk_polys
        .iter()
        .map(|p| eval_ext_poly(p, z))
        .collect();

    transcript.absorb_ext_slice(b"OOD_T", &ood_trace);
    transcript.absorb_ext_slice(b"OOD_TN", &ood_trace_next);
    transcript.absorb_ext_slice(b"OOD_Q", &ood_quotient);

    // 7. Construct DEEP combination polynomial P_0(X) on coset D
    let gamma = transcript.squeeze_ext(b"DEEP_GAMMA");
    let mut gamma_pows = Vec::with_capacity(2 * w + spec.num_quotient_chunks);
    let mut gp = GoldilocksExt2::ONE;
    for _ in 0..(2 * w + spec.num_quotient_chunks) {
        gamma_pows.push(gp);
        gp = gp.mul(gamma);
    }

    let mut p0_evals = Vec::with_capacity(d_len);
    let mut x_k = offset;
    for k in 0..d_len {
        let x_ext = GoldilocksExt2::from_base(x_k);
        let inv_xz = x_ext.sub(z).inv();
        let inv_xgz = x_ext.sub(gz).inv();

        let mut num_z = GoldilocksExt2::ZERO;
        let mut num_gz = GoldilocksExt2::ZERO;
        for j in 0..w {
            let t_val = GoldilocksExt2::from_base(trace_cosets[j][k]);
            num_z = num_z.add(gamma_pows[j].mul(t_val.sub(ood_trace[j])));
            num_gz = num_gz.add(gamma_pows[w + j].mul(t_val.sub(ood_trace_next[j])));
        }
        for m in 0..spec.num_quotient_chunks {
            let q_val = chunk_cosets[m][k];
            num_z = num_z.add(gamma_pows[2 * w + m].mul(q_val.sub(ood_quotient[m])));
        }
        p0_evals.push(num_z.mul(inv_xz).add(num_gz.mul(inv_xgz)));
        x_k = x_k.mul(w_coset);
    }

    // 8. Coset FRI folding over GoldilocksExt2 from D (size d_len) down to `final_domain_len`
    let mut fri_alphas = Vec::new();
    let mut fri_layer_roots = Vec::new();
    let mut fri_trees = Vec::new();
    let mut fri_pairs: Vec<Vec<(GoldilocksExt2, GoldilocksExt2)>> = Vec::new();

    // Round 0 folds `p0_evals` -> layer 1 (not merkle-committed separately; derived from trace+quotient)
    let alpha0 = transcript.squeeze_ext(b"FRI_A0");
    fri_alphas.push(alpha0);

    let mut cur_evals = {
        let half = d_len / 2;
        let mut x_i = offset;
        let mut next = Vec::with_capacity(half);
        for i in 0..half {
            next.push(fold_pair_ext(
                p0_evals[i],
                p0_evals[i + half],
                x_i,
                alpha0,
            ));
            x_i = x_i.mul(w_coset);
        }
        next
    };

    let mut cur_offset = offset.mul(offset);
    let mut round = 1usize;
    while cur_evals.len() > spec.final_domain_len {
        let cur_len = cur_evals.len();
        let half = cur_len / 2;
        let w_r = domain_generator(cur_len);

        let mut leaves = Vec::with_capacity(half);
        let mut pairs = Vec::with_capacity(half);
        for i in 0..half {
            let fp = cur_evals[i];
            let fn_ = cur_evals[i + half];
            pairs.push((fp, fn_));
            leaves.push(hash_fri_pair_leaf(fp, fn_));
        }
        let tree = build_merkle_levels(&leaves);
        let root = *tree.last().unwrap().first().unwrap();
        transcript.absorb_bytes(b"FRI_ROOT", &root);
        let alpha_r = transcript.squeeze_ext(&[b'F', round as u8]);

        fri_layer_roots.push(root);
        fri_trees.push(tree);
        fri_pairs.push(pairs);
        fri_alphas.push(alpha_r);

        let mut x_i = cur_offset;
        let mut next = Vec::with_capacity(half);
        for i in 0..half {
            let (fp, fn_) = fri_pairs.last().unwrap()[i];
            next.push(fold_pair_ext(fp, fn_, x_i, alpha_r));
            x_i = x_i.mul(w_r);
        }
        cur_evals = next;
        cur_offset = cur_offset.mul(cur_offset);
        round += 1;
    }

    // 9. Interpolate final polynomial on final coset (`cur_offset`, `spec.final_domain_len`)
    let mut final_coeffs = coset_intt_ext(&cur_evals, cur_offset);
    while final_coeffs.len() > 1 && *final_coeffs.last().unwrap() == GoldilocksExt2::ZERO {
        final_coeffs.pop();
    }
    let mut flat_final_coeffs = Vec::with_capacity(final_coeffs.len() * 2);
    for c in &final_coeffs {
        flat_final_coeffs.push(c.0.0);
        flat_final_coeffs.push(c.1.0);
    }
    transcript.absorb_ext_slice(b"FINAL_POLY", &final_coeffs);

    // 10. PoW grinding + query selection
    let pow_nonce = transcript.grind_pow();
    let mut query_indices = transcript.squeeze_query_indices(pow_nonce, num_pairs, FRI_NUM_QUERIES);
    query_indices.sort_unstable();

    // 11. Build deduplicated Merkle multi-proofs for Trace & Quotient at `query_indices`
    let trace_multiproof = open_merkle_multiproof(&trace_tree, &query_indices);
    let quotient_multiproof = open_merkle_multiproof(&q_tree, &query_indices);

    // Build deduplicated Merkle multi-proofs for each committed FRI layer
    let mut layer_indices_per_round = Vec::with_capacity(fri_trees.len());
    let mut running_idx = query_indices.clone();
    for t_idx in 0..fri_trees.len() {
        let half = (d_len >> (t_idx + 1)) / 2;
        let mut next_idx: Vec<usize> = running_idx.iter().map(|&p| p % half).collect();
        next_idx.sort_unstable();
        next_idx.dedup();
        layer_indices_per_round.push(next_idx.clone());
        running_idx = next_idx;
    }
    let fri_multiproofs: Vec<Vec<[u8; 32]>> = fri_trees
        .iter()
        .zip(layer_indices_per_round.iter())
        .map(|(tree, idxs)| open_merkle_multiproof(tree, idxs))
        .collect();

    // 12. Collect per-query leaf payloads (canonical ascending order by query_indices)
    let mut queries = Vec::with_capacity(query_indices.len());
    for &q_pos in &query_indices {
        let mut t_pos = Vec::with_capacity(w);
        let mut t_neg = Vec::with_capacity(w);
        for c in &trace_cosets {
            t_pos.push(c[q_pos].0);
            t_neg.push(c[q_pos + num_pairs].0);
        }
        let mut q_pos_row = Vec::with_capacity(spec.num_quotient_chunks);
        let mut q_neg_row = Vec::with_capacity(spec.num_quotient_chunks);
        for c in &chunk_cosets {
            let vp = c[q_pos];
            let vn = c[q_pos + num_pairs];
            q_pos_row.push([vp.0.0, vp.1.0]);
            q_neg_row.push([vn.0.0, vn.1.0]);
        }
        let mut layer_evals = Vec::with_capacity(fri_pairs.len());
        let mut layer_openings = Vec::with_capacity(fri_pairs.len());
        let mut pos = q_pos;
        for (l_idx, pairs) in fri_pairs.iter().enumerate() {
            let half = (d_len >> (l_idx + 1)) / 2;
            let pair_idx = pos % half;
            let (fp, fn_) = pairs[pair_idx];
            layer_evals.push(([fp.0.0, fp.1.0], [fn_.0.0, fn_.1.0]));
            layer_openings.push(FriLayerOpening {
                pair_index: pair_idx,
                eval_pos: fp.0.0,
                eval_neg: fn_.0.0,
                merkle_path: Vec::new(), // Compacted into layer fri_multiproofs
            });
            pos = pair_idx;
        }
        queries.push(FriQueryOpening {
            initial_pos: q_pos,
            trace_pair: (t_pos, t_neg),
            quotient_pair: (q_pos_row, q_neg_row),
            layer_evals,
            layer_openings,
        });
    }

    RecursiveProofPayload {
        trace_commitments: vec![*public_binding, trace_root, q_root],
        ood_trace_evals: ood_trace.iter().map(|v| [v.0.0, v.1.0]).collect(),
        ood_trace_next_evals: ood_trace_next.iter().map(|v| [v.0.0, v.1.0]).collect(),
        ood_quotient_evals: ood_quotient.iter().map(|v| [v.0.0, v.1.0]).collect(),
        trace_multiproof,
        quotient_multiproof,
        fri_layer_roots,
        fri_multiproofs,
        queries,
        final_poly_coeffs: flat_final_coeffs,
        pow_nonce,
    }
}

pub(crate) fn deep_stark_verify<E: StarkAirEvaluator>(
    spec: &StarkAirSpec,
    selector_coeffs: &[Vec<GoldilocksField>],
    evaluator: &E,
    public_binding: &[u8; 32],
    proof: &RecursiveProofPayload,
) -> bool {
    let n = spec.trace_len;
    let w = spec.num_cols;
    let d_len = n * FRI_BLOWUP;
    let num_pairs = d_len / 2;
    let offset = GoldilocksField::new(COSET_OFFSET);
    let g = domain_generator(n);
    let w_coset = domain_generator(d_len);

    if proof.trace_commitments.len() != 3
        || proof.trace_commitments[0] != *public_binding
        || proof.ood_trace_evals.len() != w
        || proof.ood_trace_next_evals.len() != w
        || proof.ood_quotient_evals.len() != spec.num_quotient_chunks
        || proof.final_poly_coeffs.is_empty()
        || proof.final_poly_coeffs.len() % 2 != 0
    {
        return false;
    }

    // Check strict final polynomial degree bound: (N + blinding_deg) / (d_len / final_domain_len)
    let reduction = d_len / spec.final_domain_len;
    let max_final_terms = ((n + spec.blinding_deg) / reduction) + 2;
    if (proof.final_poly_coeffs.len() / 2) > max_final_terms {
        return false;
    }

    let expected_fri_layers = (num_pairs.trailing_zeros() - spec.final_domain_len.trailing_zeros()) as usize;
    if proof.fri_layer_roots.len() != expected_fri_layers
        || proof.fri_multiproofs.len() != expected_fri_layers
    {
        return false;
    }

    let trace_root = proof.trace_commitments[1];
    let q_root = proof.trace_commitments[2];

    let mut transcript = Transcript::new(spec.domain_tag, public_binding);
    transcript.absorb_bytes(b"TRACE_ROOT", &trace_root);
    let alpha = transcript.squeeze_ext(b"ALPHA");

    transcript.absorb_bytes(b"QUOTIENT_ROOT", &q_root);
    let z = transcript.squeeze_ext(b"DEEP_Z");
    let gz = z.mul_base(g);

    // Reject degenerate OOD point in base field / subgroup
    let z_h_z = z.pow(n as u64).sub(GoldilocksExt2::ONE);
    if z_h_z == GoldilocksExt2::ZERO {
        return false;
    }

    let to_ext = |pair: [u64; 2]| -> Option<GoldilocksExt2> {
        if pair[0] >= GOLDILOCKS_ORDER || pair[1] >= GOLDILOCKS_ORDER {
            None
        } else {
            Some(GoldilocksExt2(
                GoldilocksField::new(pair[0]),
                GoldilocksField::new(pair[1]),
            ))
        }
    };

    let mut ood_trace = Vec::with_capacity(w);
    let mut ood_trace_next = Vec::with_capacity(w);
    for i in 0..w {
        let Some(tv) = to_ext(proof.ood_trace_evals[i]) else { return false };
        let Some(tn) = to_ext(proof.ood_trace_next_evals[i]) else { return false };
        ood_trace.push(tv);
        ood_trace_next.push(tn);
    }
    let mut ood_quotient = Vec::with_capacity(spec.num_quotient_chunks);
    for &qp in &proof.ood_quotient_evals {
        let Some(qv) = to_ext(qp) else { return false };
        ood_quotient.push(qv);
    }

    // VERIFY OOD ALGEBRAIC AIR IDENTITY: CombinedConstraints(T(z), T(g*z)) == Z_H(z) * sum (z^N)^m Q_m(z)
    let selectors_at_z: Vec<GoldilocksExt2> = selector_coeffs
        .iter()
        .map(|sc| eval_base_poly_at_ext(sc, z))
        .collect();
    let lhs = evaluator.eval_combined_constraints(&ood_trace, &ood_trace_next, &selectors_at_z, z, g, alpha);
    let z_n = z.pow(n as u64);
    let mut q_at_z = GoldilocksExt2::ZERO;
    let mut z_n_pow = GoldilocksExt2::ONE;
    for &qm in &ood_quotient {
        q_at_z = q_at_z.add(qm.mul(z_n_pow));
        z_n_pow = z_n_pow.mul(z_n);
    }
    if lhs != z_h_z.mul(q_at_z) {
        return false;
    }

    transcript.absorb_ext_slice(b"OOD_T", &ood_trace);
    transcript.absorb_ext_slice(b"OOD_TN", &ood_trace_next);
    transcript.absorb_ext_slice(b"OOD_Q", &ood_quotient);
    let gamma = transcript.squeeze_ext(b"DEEP_GAMMA");

    let alpha0 = transcript.squeeze_ext(b"FRI_A0");
    let mut fri_alphas = Vec::with_capacity(1 + expected_fri_layers);
    fri_alphas.push(alpha0);
    for (r_idx, root) in proof.fri_layer_roots.iter().enumerate() {
        transcript.absorb_bytes(b"FRI_ROOT", root);
        fri_alphas.push(transcript.squeeze_ext(&[b'F', (r_idx + 1) as u8]));
    }

    let mut final_coeffs = Vec::with_capacity(proof.final_poly_coeffs.len() / 2);
    for chunk in proof.final_poly_coeffs.chunks_exact(2) {
        let Some(c) = to_ext([chunk[0], chunk[1]]) else {
            return false;
        };
        final_coeffs.push(c);
    }
    transcript.absorb_ext_slice(b"FINAL_POLY", &final_coeffs);

    if !transcript.check_pow(proof.pow_nonce) {
        return false;
    }

    let mut expected_indices = transcript.squeeze_query_indices(proof.pow_nonce, num_pairs, FRI_NUM_QUERIES);
    expected_indices.sort_unstable();
    if proof.queries.len() != expected_indices.len() {
        return false;
    }

    // Verify all queried trace & quotient leaf hashes via Merkle multi-proofs
    let mut trace_leaf_pairs = Vec::with_capacity(expected_indices.len());
    let mut q_leaf_pairs = Vec::with_capacity(expected_indices.len());
    let mut p0_pairs: Vec<(usize, GoldilocksExt2, GoldilocksExt2)> = Vec::with_capacity(expected_indices.len());

    let mut gamma_pows = Vec::with_capacity(2 * w + spec.num_quotient_chunks);
    let mut gp = GoldilocksExt2::ONE;
    for _ in 0..(2 * w + spec.num_quotient_chunks) {
        gamma_pows.push(gp);
        gp = gp.mul(gamma);
    }

    for (idx_pos, q) in proof.queries.iter().enumerate() {
        let q_pos = expected_indices[idx_pos];
        if q.initial_pos != q_pos
            || q.trace_pair.0.len() != w
            || q.trace_pair.1.len() != w
            || q.quotient_pair.0.len() != spec.num_quotient_chunks
            || q.quotient_pair.1.len() != spec.num_quotient_chunks
            || q.layer_evals.len() != expected_fri_layers
        {
            return false;
        }
        let mut t_pos = Vec::with_capacity(w);
        let mut t_neg = Vec::with_capacity(w);
        for j in 0..w {
            if q.trace_pair.0[j] >= GOLDILOCKS_ORDER || q.trace_pair.1[j] >= GOLDILOCKS_ORDER {
                return false;
            }
            t_pos.push(GoldilocksField::new(q.trace_pair.0[j]));
            t_neg.push(GoldilocksField::new(q.trace_pair.1[j]));
        }
        trace_leaf_pairs.push((q_pos, hash_trace_pair_leaf(&t_pos, &t_neg)));

        let mut q_pos_e = Vec::with_capacity(spec.num_quotient_chunks);
        let mut q_neg_e = Vec::with_capacity(spec.num_quotient_chunks);
        for m in 0..spec.num_quotient_chunks {
            let Some(qp) = to_ext(q.quotient_pair.0[m]) else { return false };
            let Some(qn) = to_ext(q.quotient_pair.1[m]) else { return false };
            q_pos_e.push(qp);
            q_neg_e.push(qn);
        }
        q_leaf_pairs.push((q_pos, hash_ext_pair_leaf(&q_pos_e, &q_neg_e)));

        // Recompute P_0(x_pos) and P_0(-x_pos) directly from committed Trace & Quotient leaves
        let x_pos = offset.mul(w_coset.pow(q_pos as u64));
        let x_neg = x_pos.neg();

        let eval_deep_point = |x_pt: GoldilocksField, t_row: &[GoldilocksField], q_row: &[GoldilocksExt2]| -> Option<GoldilocksExt2> {
            let x_ext = GoldilocksExt2::from_base(x_pt);
            let dz = x_ext.sub(z);
            let dgz = x_ext.sub(gz);
            if dz == GoldilocksExt2::ZERO || dgz == GoldilocksExt2::ZERO {
                return None;
            }
            let mut num_z = GoldilocksExt2::ZERO;
            let mut num_gz = GoldilocksExt2::ZERO;
            for j in 0..w {
                let tv = GoldilocksExt2::from_base(t_row[j]);
                num_z = num_z.add(gamma_pows[j].mul(tv.sub(ood_trace[j])));
                num_gz = num_gz.add(gamma_pows[w + j].mul(tv.sub(ood_trace_next[j])));
            }
            for m in 0..spec.num_quotient_chunks {
                num_z = num_z.add(gamma_pows[2 * w + m].mul(q_row[m].sub(ood_quotient[m])));
            }
            Some(num_z.mul(dz.inv()).add(num_gz.mul(dgz.inv())))
        };

        let Some(p0_pos) = eval_deep_point(x_pos, &t_pos, &q_pos_e) else { return false };
        let Some(p0_neg) = eval_deep_point(x_neg, &t_neg, &q_neg_e) else { return false };
        p0_pairs.push((q_pos, p0_pos, p0_neg));
    }

    if !verify_merkle_multiproof(num_pairs, &trace_leaf_pairs, &proof.trace_multiproof, &trace_root) {
        return false;
    }
    if !verify_merkle_multiproof(num_pairs, &q_leaf_pairs, &proof.quotient_multiproof, &q_root) {
        return false;
    }

    // Verify all FRI folding rounds and layer Merkle multi-proofs
    let mut prev_folded: Vec<(usize, GoldilocksExt2)> = p0_pairs
        .iter()
        .map(|&(q_pos, p_pos, p_neg)| {
            let x_pos = offset.mul(w_coset.pow(q_pos as u64));
            (q_pos, fold_pair_ext(p_pos, p_neg, x_pos, fri_alphas[0]))
        })
        .collect();

    let mut cur_offset = offset.mul(offset);
    for l_idx in 0..expected_fri_layers {
        let layer_len = d_len >> (l_idx + 1);
        let half = layer_len / 2;
        let w_r = domain_generator(layer_len);

        // Deduplicated map of (pair_idx -> leaf_hash, (fp, fn_))
        let mut leaves_map: Vec<(usize, [u8; 32], GoldilocksExt2, GoldilocksExt2)> =
            Vec::with_capacity(proof.queries.len());
        let mut next_folded = Vec::with_capacity(proof.queries.len());

        for (q_i, q) in proof.queries.iter().enumerate() {
            let (in_idx, expected_val) = prev_folded[q_i];
            let pair_idx = in_idx % half;
            let (ep_arr, en_arr) = q.layer_evals[l_idx];
            let Some(fp) = to_ext(ep_arr) else { return false };
            let Some(fn_) = to_ext(en_arr) else { return false };
            let actual_val = if in_idx < half { fp } else { fn_ };
            if actual_val != expected_val {
                return false;
            }
            if let Some(existing) = leaves_map.iter().find(|e| e.0 == pair_idx) {
                if existing.2 != fp || existing.3 != fn_ {
                    return false;
                }
            } else {
                leaves_map.push((pair_idx, hash_fri_pair_leaf(fp, fn_), fp, fn_));
            }
            let x_i = cur_offset.mul(w_r.pow(pair_idx as u64));
            next_folded.push((pair_idx, fold_pair_ext(fp, fn_, x_i, fri_alphas[l_idx + 1])));
        }

        leaves_map.sort_by_key(|e| e.0);
        let sorted_leaf_hashes: Vec<(usize, [u8; 32])> =
            leaves_map.iter().map(|e| (e.0, e.1)).collect();
        if !verify_merkle_multiproof(
            half,
            &sorted_leaf_hashes,
            &proof.fri_multiproofs[l_idx],
            &proof.fri_layer_roots[l_idx],
        ) {
            return false;
        }
        prev_folded = next_folded;
        cur_offset = cur_offset.mul(cur_offset);
    }

    // Verify final folded evaluations match `final_poly_coeffs` on `final_domain_len`
    let final_w = domain_generator(spec.final_domain_len);
    for (final_idx, folded_val) in prev_folded {
        let final_x = GoldilocksExt2::from_base(cur_offset.mul(final_w.pow(final_idx as u64)));
        if eval_ext_poly(&final_coeffs, final_x) != folded_val {
            return false;
        }
    }

    true
}

// ================================================================================================
// Block State Transition AIR (2 chained Poseidon2 compressions -> 64 rows, 27 columns)
// Columns: 0..12 = Poseidon2 state S, 12..24 = S7=(S+rc)^7, 24 = u_int2, 25..27 = aux
// Simplified for 64 rows: 1 Poseidon2 round per row (2 slots * 32 rows = 64 rows, W = 25 cols)
// ================================================================================================

const BLOCK_N: usize = 64;
const BLOCK_W: usize = 25; // 0..12 state S, 12..24 S7=(S+rc)^7, 24 saved slot0_out? No, 30 rounds * 1 row + 1 init_mds!
const BLOCK_SLOTS: usize = 2;
const BLOCK_STRIDE: usize = 32; // rows 0..32: Slot 0; rows 32..64: Slot 1 (row 0 = init, 1..30 rounds, row 31 = output)

fn block_spec() -> StarkAirSpec {
    StarkAirSpec {
        trace_len: BLOCK_N,
        num_cols: BLOCK_W,
        num_quotient_chunks: 7,
        blinding_deg: 6,
        final_domain_len: 16,
        domain_tag: b"ProofCash_BLOCK_STARK_v2",
    }
}

struct BlockSelectors {
    coeffs: Vec<Vec<GoldilocksField>>,
    cosets: Vec<Vec<GoldilocksField>>,
}

fn block_selectors() -> &'static BlockSelectors {
    static CELL: OnceLock<BlockSelectors> = OnceLock::new();
    CELL.get_or_init(|| {
        // Selectors: 0..12 Pre_rc[0..12], 12 is_init_mds, 13 is_ext, 14 is_int, 15 is_slot0_out_row31,
        // 16 is_slot0_to_slot1_init, 17 is_slot0_start, 18 is_slot1_end
        let num_sel = 19;
        let mut evals = vec![vec![GoldilocksField::ZERO; BLOCK_N]; num_sel];
        for row in 0..BLOCK_N {
            let slot = row / BLOCK_STRIDE;
            let r = row % BLOCK_STRIDE;
            if slot < BLOCK_SLOTS {
                if r == 0 {
                    evals[12][row] = GoldilocksField::ONE; // row -> row+1 applies ext_mds
                    if slot == 0 {
                        evals[17][row] = GoldilocksField::ONE;
                    }
                } else if r >= 1 && r <= 30 {
                    let round_idx = r - 1;
                    for lane in 0..POSEIDON2_WIDTH {
                        evals[lane][row] = poseidon2_round_constant(round_idx, lane);
                    }
                    if round_idx < 4 || round_idx >= 26 {
                        evals[13][row] = GoldilocksField::ONE; // is_ext
                    } else {
                        evals[14][row] = GoldilocksField::ONE; // is_int
                    }
                }
            }
            if row == 31 {
                evals[15][row] = GoldilocksField::ONE; // bind S[0..4] to S[24]? No, copy slot0 output into S7? Handled directly via row31 -> row32?
                // Wait: Poseidon2 output lands on row 31, which is adjacent to row 32 (start of Slot 1)!
            }
            if row == 63 {
                evals[18][row] = GoldilocksField::ONE; // final binding output row
            }
        }
        let d_len = BLOCK_N * FRI_BLOWUP;
        let coeffs = interpolate_selectors(&evals, BLOCK_N);
        let cosets = coset_eval_selectors(&coeffs, d_len);
        BlockSelectors { coeffs, cosets }
    })
}

pub(crate) fn ext_mds_12(s: &[GoldilocksExt2; POSEIDON2_WIDTH]) -> [GoldilocksExt2; POSEIDON2_WIDTH] {
    let mut out = *s;
    for chunk in 0..3 {
        let b = chunk * 4;
        let x0 = out[b];
        let x1 = out[b + 1];
        let x2 = out[b + 2];
        let x3 = out[b + 3];
        let t01 = x0.add(x1);
        let t23 = x2.add(x3);
        let t0123 = t01.add(t23);
        let t01123 = t0123.add(x1);
        let t01233 = t0123.add(x3);
        out[b + 3] = t01233.add(x0.add(x0));
        out[b + 1] = t01123.add(x2.add(x2));
        out[b] = t01123.add(t01);
        out[b + 2] = t01233.add(t23);
    }
    let mut stored = [GoldilocksExt2::ZERO; 4];
    for j in 0..4 {
        stored[j] = out[j].add(out[4 + j]).add(out[8 + j]);
    }
    for i in 0..POSEIDON2_WIDTH {
        out[i] = out[i].add(stored[i % 4]);
    }
    out
}

pub(crate) fn int_mds_12(s: &[GoldilocksExt2; POSEIDON2_WIDTH]) -> [GoldilocksExt2; POSEIDON2_WIDTH] {
    let mut sum = GoldilocksExt2::ZERO;
    for v in s.iter() {
        sum = sum.add(*v);
    }
    let mut out = *s;
    for (i, v) in out.iter_mut().enumerate() {
        let diag = GoldilocksField::new(proofcash_crypto::poseidon2::POSEIDON2_INTERNAL_DIAG[i]);
        *v = v.mul_base(diag).add(sum);
    }
    out
}

struct BlockStateAir {
    parent_state_limbs: [GoldilocksField; 5],
    parent_proof_limbs: [GoldilocksField; 5],
    curr_state_limbs: [GoldilocksField; 5],
    expected_folded: [GoldilocksField; 4],
    expected_binding: [GoldilocksField; 4],
}

impl StarkAirEvaluator for BlockStateAir {
    fn eval_combined_constraints(
        &self,
        cur: &[GoldilocksExt2],
        next: &[GoldilocksExt2],
        sel: &[GoldilocksExt2],
        point: GoldilocksExt2,
        subgroup_gen: GoldilocksField,
        alpha: GoldilocksExt2,
    ) -> GoldilocksExt2 {
        let mut acc = GoldilocksExt2::ZERO;
        let mut a_pow = GoldilocksExt2::ONE;
        let mut push = |res: GoldilocksExt2| {
            acc = acc.add(a_pow.mul(res));
            a_pow = a_pow.mul(alpha);
        };

        // Unconditional S7 consistency: col[12+j] == (col[j] + Pre_rc[j])^7
        for j in 0..POSEIDON2_WIDTH {
            let s7 = cur[j].add(sel[j]).sbox();
            push(cur[12 + j].sub(s7));
        }

        // Row r == 0 -> r == 1 initial external MDS
        let cur_s: [GoldilocksExt2; 12] = cur[0..12].try_into().unwrap();
        let init_mds = ext_mds_12(&cur_s);
        let is_init = sel[12];
        for j in 0..POSEIDON2_WIDTH {
            push(is_init.mul(next[j].sub(init_mds[j])));
        }

        // External full rounds
        let s7_arr: [GoldilocksExt2; 12] = cur[12..24].try_into().unwrap();
        let after_ext = ext_mds_12(&s7_arr);
        let is_ext = sel[13];
        for j in 0..POSEIDON2_WIDTH {
            push(is_ext.mul(next[j].sub(after_ext[j])));
        }

        // Internal partial rounds (only lane 0 uses S7)
        let mut int_in = cur_s;
        int_in[0] = cur[12];
        let after_int = int_mds_12(&int_in);
        let is_int = sel[14];
        for j in 0..POSEIDON2_WIDTH {
            push(is_int.mul(next[j].sub(after_int[j])));
        }

        // Boundary at Row 0: S == goldilocks_hash_initial_state(parent_state_root, parent_proof_hash)
        let is_row0 = sel[17];
        let cap0 = GoldilocksExt2::from_base(GoldilocksField::new(0x504F_5332_4D4D_5233));
        let cap1 = GoldilocksExt2::from_base(GoldilocksField::new(64));
        for j in 0..5 {
            push(is_row0.mul(cur[j].sub(GoldilocksExt2::from_base(self.parent_state_limbs[j]))));
            push(is_row0.mul(cur[5 + j].sub(GoldilocksExt2::from_base(self.parent_proof_limbs[j]))));
        }
        push(is_row0.mul(cur[10].sub(cap0)));
        push(is_row0.mul(cur[11].sub(cap1)));

        // Boundary at Row 31 (Slot 0 output) -> verify matches expected_folded AND binds Slot 1 input at Row 32
        let is_row31 = sel[15];
        for j in 0..4 {
            push(is_row31.mul(cur[j].sub(GoldilocksExt2::from_base(self.expected_folded[j]))));
        }
        // Check Row 32 right inputs == pack(current_state_root) & left inputs == pack(folded)
        let folded_bytes = limbs4_to_bytes32(&self.expected_folded);
        let folded_limbs = pack_32_bytes_injective(&folded_bytes);
        for j in 0..5 {
            push(is_row31.mul(next[j].sub(GoldilocksExt2::from_base(folded_limbs[j]))));
            push(is_row31.mul(next[5 + j].sub(GoldilocksExt2::from_base(self.curr_state_limbs[j]))));
        }
        push(is_row31.mul(next[10].sub(cap0)));
        push(is_row31.mul(next[11].sub(cap1)));

        // Boundary at Row 63 (Slot 1 output) == expected_binding
        let is_row63 = sel[18];
        for j in 0..4 {
            push(is_row63.mul(cur[j].sub(GoldilocksExt2::from_base(self.expected_binding[j]))));
        }

        let _ = (point, subgroup_gen);
        acc
    }
}

fn fill_poseidon2_slot_rows(
    cols: &mut [Vec<GoldilocksField>],
    start_row: usize,
    init_state: [GoldilocksField; POSEIDON2_WIDTH],
) -> [GoldilocksField; 4] {
    let mut state = init_state;
    // Row `start_row`: initial state before external MDS
    for j in 0..POSEIDON2_WIDTH {
        cols[j][start_row] = state[j];
        cols[12 + j][start_row] = state[j].sbox();
    }
    apply_external_mds_12(&mut state);
    for round_idx in 0..30usize {
        let row = start_row + 1 + round_idx;
        for j in 0..POSEIDON2_WIDTH {
            cols[j][row] = state[j];
            let rc = poseidon2_round_constant(round_idx, j);
            cols[12 + j][row] = state[j].add(rc).sbox();
        }
        if round_idx < 4 || round_idx >= 26 {
            for j in 0..POSEIDON2_WIDTH {
                state[j] = cols[12 + j][row];
            }
            apply_external_mds_12(&mut state);
        } else {
            state[0] = cols[12][row];
            proofcash_crypto::poseidon2::apply_internal_mds_12(&mut state);
        }
    }
    let out_row = start_row + 31;
    for j in 0..POSEIDON2_WIDTH {
        cols[j][out_row] = state[j];
        cols[12 + j][out_row] = state[j].sbox();
    }
    [state[0], state[1], state[2], state[3]]
}

fn block_public_binding(
    current_state_root: &[u8; 32],
    parent_state_root: &[u8; 32],
    parent_proof_hash: &[u8; 32],
) -> ([u8; 32], [GoldilocksField; 4], [GoldilocksField; 4]) {
    let s0 = goldilocks_hash_initial_state(parent_state_root, parent_proof_hash);
    let mut perm0 = s0;
    proofcash_crypto::poseidon2::poseidon2_permute_12(&mut perm0);
    let folded_fields = [perm0[0], perm0[1], perm0[2], perm0[3]];
    let folded_bytes = limbs4_to_bytes32(&folded_fields);

    let s1 = goldilocks_hash_initial_state(&folded_bytes, current_state_root);
    let mut perm1 = s1;
    proofcash_crypto::poseidon2::poseidon2_permute_12(&mut perm1);
    let binding_fields = [perm1[0], perm1[1], perm1[2], perm1[3]];
    let binding_bytes = limbs4_to_bytes32(&binding_fields);
    (binding_bytes, folded_fields, binding_fields)
}

pub struct RecursiveFriProver;

impl RecursiveFriProver {
    /// Generates a verifiable Goldilocks+Ext2 DEEP-FRI STARK proof attesting to the inductive
    /// Poseidon2 state-transition hash chain `Poseidon2(Poseidon2(parent_root, parent_proof), current_root)`.
    pub fn prove_inductive_step(
        current_state_root: &[u8; 32],
        parent_state_root: &[u8; 32],
        parent_proof_hash: &[u8; 32],
    ) -> RecursiveProofPayload {
        let (binding_bytes, expected_folded, expected_binding) =
            block_public_binding(current_state_root, parent_state_root, parent_proof_hash);

        let mut cols = vec![vec![GoldilocksField::ZERO; BLOCK_N]; BLOCK_W];
        let s0 = goldilocks_hash_initial_state(parent_state_root, parent_proof_hash);
        let f_out = fill_poseidon2_slot_rows(&mut cols, 0, s0);
        debug_assert_eq!(f_out, expected_folded);
        let folded_bytes = limbs4_to_bytes32(&f_out);
        let s1 = goldilocks_hash_initial_state(&folded_bytes, current_state_root);
        let b_out = fill_poseidon2_slot_rows(&mut cols, 32, s1);
        debug_assert_eq!(b_out, expected_binding);

        let air = BlockStateAir {
            parent_state_limbs: pack_32_bytes_injective(parent_state_root),
            parent_proof_limbs: pack_32_bytes_injective(parent_proof_hash),
            curr_state_limbs: pack_32_bytes_injective(current_state_root),
            expected_folded,
            expected_binding,
        };
        let sel = block_selectors();
        let blind_seed = blake3_digest(&[binding_bytes.as_slice(), b"BLK_BLIND"].concat());
        deep_stark_prove(&block_spec(), &cols, &sel.cosets, &air, &binding_bytes, &blind_seed)
    }
}

pub struct RecursiveFriVerifier;

impl RecursiveFriVerifier {
    /// Target proof payload size budget (~44.2 KB upper target)
    pub const TARGET_PROOF_SIZE_BYTES: usize = 44_200;
    /// Maximum allowed O(1) succinct proof size
    pub const MAX_PROOF_SIZE_BYTES: usize = 48_000;

    /// Verifies that a recursive block transition proof satisfies full DEEP-STARK AIR identities,
    /// Merkle-authenticated OOD openings, coset FRI folding, and 16-bit transcript PoW.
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
        let (binding_bytes, expected_folded, expected_binding) =
            block_public_binding(current_state_root, parent_state_root, parent_proof_hash);
        if binding_bytes == [0u8; 32] {
            return false;
        }
        let air = BlockStateAir {
            parent_state_limbs: pack_32_bytes_injective(parent_state_root),
            parent_proof_limbs: pack_32_bytes_injective(parent_proof_hash),
            curr_state_limbs: pack_32_bytes_injective(current_state_root),
            expected_folded,
            expected_binding,
        };
        let sel = block_selectors();
        deep_stark_verify(&block_spec(), &sel.coeffs, &air, &binding_bytes, proof_payload)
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

        let payload =
            RecursiveFriProver::prove_inductive_step(&curr_root, &parent_root, &parent_proof);
        let serialized_len = bincode::serialize(&payload).unwrap().len();
        eprintln!("Block STARK proof size: {} bytes", serialized_len);
        assert!(
            serialized_len <= RecursiveFriVerifier::MAX_PROOF_SIZE_BYTES,
            "Block STARK size {} exceeded 48 KB limit",
            serialized_len
        );
        assert!(RecursiveFriVerifier::verify_inductive_step(
            &curr_root,
            &parent_root,
            &parent_proof,
            &payload
        ));

        // Reject tampered trace/FRI/OOD/final_poly values
        let mut forged = payload.clone();
        forged.final_poly_coeffs[0] ^= 1;
        assert!(!RecursiveFriVerifier::verify_inductive_step(
            &curr_root,
            &parent_root,
            &parent_proof,
            &forged
        ));

        let mut forged_ood = payload.clone();
        forged_ood.ood_trace_evals[0][0] ^= 1;
        assert!(!RecursiveFriVerifier::verify_inductive_step(
            &curr_root,
            &parent_root,
            &parent_proof,
            &forged_ood
        ));

        let mut forged_q = payload.clone();
        forged_q.queries[0].trace_pair.0[0] ^= 1;
        assert!(!RecursiveFriVerifier::verify_inductive_step(
            &curr_root,
            &parent_root,
            &parent_proof,
            &forged_q
        ));

        // Reject wrong state root
        assert!(!RecursiveFriVerifier::verify_inductive_step(
            &[0x99u8; 32],
            &parent_root,
            &parent_proof,
            &payload
        ));
    }

    #[test]
    fn genesis_constant_matches_computed_hash_and_pow_and_stark_are_valid() {
        use proofcash_core::block::{
            BlockHeader, GENESIS_BLOCK_HASH, GENESIS_STATE_ROOT, GENESIS_TARGET,
        };
        use proofcash_crypto::blake3_hash::verify_difficulty;

        let genesis = BlockHeader::genesis();
        assert_eq!(genesis.block_hash(), GENESIS_BLOCK_HASH);
        assert!(genesis.recursive_proof.len() <= RecursiveFriVerifier::MAX_PROOF_SIZE_BYTES);
        assert!(verify_difficulty(&genesis.pow_hash(&[0u8; 32]), &GENESIS_TARGET));

        let stark: RecursiveProofPayload =
            bincode::deserialize(&genesis.recursive_proof).expect("genesis proof must deserialize");
        assert!(RecursiveFriVerifier::verify_inductive_step(
            &GENESIS_STATE_ROOT,
            &[0u8; 32],
            &[0u8; 32],
            &stark,
        ));
    }
}
