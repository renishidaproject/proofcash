//! Shared Plonky3 (`0.3.0`) Goldilocks + Ext2 + Blake3 STARK Backend
//!
//! Replaces the custom hand-rolled FRI verifier with Plonky3's audited-design
//! `TwoAdicFriPcs` (for deterministic public block proofs) and `HidingFriPcs` +
//! `MerkleTreeHidingMmcs` (for zero-knowledge shielded spend proofs).
//!
//! Security parameters (ethSTARK conjectured regime + Johnson-bound worst-case):
//! - Base field: Goldilocks `F_p`, `p = 2^64 - 2^32 + 1`
//! - Challenge extension: `BinomialExtensionField<Goldilocks, 2>` (`X^2 - 7`, ~128-bit OOD)
//! - `P3_LOG_BLOWUP = 3` (`blowup = 8`, rate `rho = 1/8`, `3` bits/query conjectured, `1.5` bits/query Johnson bound)
//! - `P3_NUM_QUERIES = 28` (`84` bits conjectured / `42` bits Johnson bound)
//! - `P3_POW_BITS = 16` (Fiat-Shamir Blake3 grinding)
//! - **Total conjectured ethSTARK soundness:** `3 * 28 + 16 = 100 bits`
//! - **Total provable Johnson-bound soundness:** `1.5 * 28 + 16 = 58 bits`

use p3_air::AirBuilder;
use p3_blake3::Blake3;
use p3_challenger::{
    CanObserve, CanSample, CanSampleBits, FieldChallenger, GrindingChallenger, HashChallenger,
};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::integers::QuotientMap;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField64};
use p3_fri::{FriParameters, HidingFriPcs, TwoAdicFriPcs};
use p3_goldilocks::Goldilocks;
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_symmetric::{CompressionFunctionFromHasher, Hash, SerializingHasher};
use p3_uni_stark::StarkConfig;
use p3_util::log2_ceil_u64;
use proofcash_crypto::poseidon2::{
    apply_external_mds_12, apply_internal_mds_12, poseidon2_round_constant,
    POSEIDON2_INTERNAL_DIAG, POSEIDON2_WIDTH,
};
use proofcash_crypto::GoldilocksField;
use rand::rngs::SmallRng;
use rand::SeedableRng;

pub const P3_LOG_BLOWUP: usize = 3; // 8x blowup (covers degree-7 Poseidon2 S-box)
pub const P3_NUM_QUERIES: usize = 28; // 3 * 28 + 16 = 100 bits conjectured ethSTARK soundness
pub const P3_POW_BITS: usize = 16;
pub const P3_LOG_FINAL_POLY_LEN: usize = 0;
pub const P3_ZK_RANDOM_CODEWORDS: usize = 4;

pub const POSEIDON2_HALF_F: usize = 4;
pub const POSEIDON2_PARTIAL_R: usize = 22;
/// Trace columns required for one complete 12-wide Poseidon2 permutation row:
/// `in_state (12) + s7_ext_pre (48) + s7_int (22) + s7_ext_post (48) = 130`.
pub const POSEIDON2_PERM_COLS: usize = 12 + POSEIDON2_HALF_F * 12 + POSEIDON2_PARTIAL_R + POSEIDON2_HALF_F * 12;

pub type Val = Goldilocks;
pub type Challenge = BinomialExtensionField<Val, 2>;
pub type ByteHash = Blake3;
pub type FieldHash = SerializingHasher<ByteHash>;
pub type Compress = CompressionFunctionFromHasher<ByteHash, 2, 32>;
pub type ValMmcs = MerkleTreeMmcs<Val, u8, FieldHash, Compress, 32>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
/// Byte-for-byte identical to `p3_challenger::SerializingChallenger64<Goldilocks, HashChallenger<u8, Blake3, 32>>`,
/// except fixes the 32-bit WASM truncation bug in `CanSampleBits::sample_bits` where
/// `F::ORDER_U64 as usize` truncated `2^64 - 2^32 + 1` to `1` and panicked inside `grind()`.
#[derive(Clone, Debug)]
pub struct GoldilocksWasmChallenger {
    inner: HashChallenger<u8, Blake3, 32>,
}

impl GoldilocksWasmChallenger {
    pub const fn from_hasher(initial_state: Vec<u8>, hasher: Blake3) -> Self {
        Self {
            inner: HashChallenger::new(initial_state, hasher),
        }
    }
}

impl CanObserve<Val> for GoldilocksWasmChallenger {
    fn observe(&mut self, value: Val) {
        self.inner.observe_slice(&value.to_unique_u64().to_le_bytes());
    }
}

impl<const N: usize> CanObserve<Hash<Val, u8, N>> for GoldilocksWasmChallenger {
    fn observe(&mut self, values: Hash<Val, u8, N>) {
        for value in values {
            self.inner.observe(value);
        }
    }
}

impl<const N: usize> CanObserve<Hash<Val, u64, N>> for GoldilocksWasmChallenger {
    fn observe(&mut self, values: Hash<Val, u64, N>) {
        for value in values {
            self.inner.observe_slice(&value.to_le_bytes());
        }
    }
}

impl<EF: BasedVectorSpace<Val>> CanSample<EF> for GoldilocksWasmChallenger {
    fn sample(&mut self) -> EF {
        let modulus = Val::ORDER_U64;
        let log_size = log2_ceil_u64(modulus) as u32;
        let pow_of_two_bound = ((1u128 << log_size) - 1) as u64;
        let sample_base = |inner: &mut HashChallenger<u8, Blake3, 32>| loop {
            let value = u64::from_le_bytes(inner.sample_array()) & pow_of_two_bound;
            if value < modulus {
                return unsafe { Val::from_canonical_unchecked(value) };
            }
        };
        EF::from_basis_coefficients_fn(|_| sample_base(&mut self.inner))
    }
}

impl CanSampleBits<usize> for GoldilocksWasmChallenger {
    fn sample_bits(&mut self, bits: usize) -> usize {
        assert!(bits < (usize::BITS as usize));
        assert!((1u64 << bits) <= Val::ORDER_U64);
        let rand_usize = u64::from_le_bytes(self.inner.sample_array()) as usize;
        rand_usize & ((1usize << bits) - 1)
    }
}

impl GrindingChallenger for GoldilocksWasmChallenger {
    type Witness = Val;

    fn grind(&mut self, bits: usize) -> Self::Witness {
        assert!(bits < (usize::BITS as usize));
        assert!((1u64 << bits) < Val::ORDER_U64);
        let mut i = 0u64;
        loop {
            let w = unsafe { Val::from_canonical_unchecked(i) };
            if self.clone().check_witness(bits, w) {
                assert!(self.check_witness(bits, w));
                return w;
            }
            i = i.wrapping_add(1);
            assert!(i < Val::ORDER_U64, "failed to find PoW witness");
        }
    }
}

impl FieldChallenger<Val> for GoldilocksWasmChallenger {}

pub type Challenger = GoldilocksWasmChallenger;
pub type Dft = Radix2DitParallel<Val>;

// Deterministic PCS for public recursive block state proofs
pub type BlockPcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;
pub type BlockP3Config = StarkConfig<BlockPcs, Challenge, Challenger>;

// True ZK hiding PCS for shielded spend proofs (blinds leaves with 4 Goldilocks = 256-bit salt + random codewords)
pub type SpendValMmcs = MerkleTreeHidingMmcs<Val, u8, FieldHash, Compress, SmallRng, 32, 4>;
pub type SpendChallengeMmcs = ExtensionMmcs<Val, Challenge, SpendValMmcs>;
pub type SpendPcs = HidingFriPcs<Val, Dft, SpendValMmcs, SpendChallengeMmcs, SmallRng>;
pub type SpendP3Config = StarkConfig<SpendPcs, Challenge, Challenger>;

pub fn build_block_config(domain_tag: &[u8]) -> BlockP3Config {
    let byte_hash = Blake3;
    let field_hash = SerializingHasher::new(byte_hash);
    let compress = CompressionFunctionFromHasher::new(byte_hash);
    let val_mmcs = ValMmcs::new(field_hash, compress);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup: P3_LOG_BLOWUP,
        log_final_poly_len: P3_LOG_FINAL_POLY_LEN,
        num_queries: P3_NUM_QUERIES,
        proof_of_work_bits: P3_POW_BITS,
        mmcs: challenge_mmcs,
    };
    let pcs = BlockPcs::new(Dft::default(), val_mmcs, fri_params);
    let challenger = Challenger::from_hasher(domain_tag.to_vec(), byte_hash);
    BlockP3Config::new(pcs, challenger)
}

pub fn build_spend_config(domain_tag: &[u8], rng_seed: [u8; 32]) -> SpendP3Config {
    let byte_hash = Blake3;
    let field_hash = SerializingHasher::new(byte_hash);
    let compress = CompressionFunctionFromHasher::new(byte_hash);
    let mmcs_rng = SmallRng::from_seed(rng_seed);
    let mut pcs_seed = rng_seed;
    pcs_seed[0] ^= 0xA5;
    let pcs_rng = SmallRng::from_seed(pcs_seed);
    let val_mmcs = SpendValMmcs::new(field_hash, compress, mmcs_rng);
    let challenge_mmcs = SpendChallengeMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup: P3_LOG_BLOWUP,
        log_final_poly_len: P3_LOG_FINAL_POLY_LEN,
        num_queries: P3_NUM_QUERIES,
        proof_of_work_bits: P3_POW_BITS,
        mmcs: challenge_mmcs,
    };
    let pcs = SpendPcs::new(
        Dft::default(),
        val_mmcs,
        fri_params,
        P3_ZK_RANDOM_CODEWORDS,
        pcs_rng,
    );
    let challenger = Challenger::from_hasher(domain_tag.to_vec(), byte_hash);
    SpendP3Config::new(pcs, challenger)
}

#[inline]
pub fn to_p3(f: GoldilocksField) -> Val {
    Goldilocks::from_u64(f.0)
}

#[inline]
pub fn sbox7<E: PrimeCharacteristicRing + Clone>(x: E) -> E {
    let x2 = x.clone() * x.clone();
    let x4 = x2.clone() * x2.clone();
    x4 * x2 * x
}

fn ext_mds_expr<E: PrimeCharacteristicRing + Clone>(s: &mut [E; POSEIDON2_WIDTH]) {
    for chunk in 0..3 {
        let b = chunk * 4;
        let x0 = s[b].clone();
        let x1 = s[b + 1].clone();
        let x2 = s[b + 2].clone();
        let x3 = s[b + 3].clone();
        let t01 = x0.clone() + x1.clone();
        let t23 = x2.clone() + x3.clone();
        let t0123 = t01.clone() + t23.clone();
        let t01123 = t0123.clone() + x1;
        let t01233 = t0123 + x3;
        s[b + 3] = t01233.clone() + x0.clone() + x0;
        s[b + 1] = t01123.clone() + x2.clone() + x2;
        s[b] = t01123 + t01;
        s[b + 2] = t01233 + t23;
    }
    let stored: [E; 4] = [
        s[0].clone() + s[4].clone() + s[8].clone(),
        s[1].clone() + s[5].clone() + s[9].clone(),
        s[2].clone() + s[6].clone() + s[10].clone(),
        s[3].clone() + s[7].clone() + s[11].clone(),
    ];
    for i in 0..POSEIDON2_WIDTH {
        s[i] = s[i].clone() + stored[i % 4].clone();
    }
}

fn int_mds_expr<E: PrimeCharacteristicRing + Clone>(s: &mut [E; POSEIDON2_WIDTH]) {
    let mut sum = E::ZERO;
    for v in s.iter() {
        sum = sum + v.clone();
    }
    for (i, v) in s.iter_mut().enumerate() {
        let diag = E::from_u64(POSEIDON2_INTERNAL_DIAG[i]);
        *v = v.clone() * diag + sum.clone();
    }
}

/// Evaluates one complete 12-wide Poseidon2 permutation inside a Plonky3 `AirBuilder` row,
/// asserting every intermediate S-box witness column against hardcoded Grain-LFSR round constants,
/// and returns the resulting 12 output state expressions.
pub fn eval_poseidon2_perm_row<AB: AirBuilder>(
    builder: &mut AB,
    row: &[AB::Var],
) -> [AB::Expr; POSEIDON2_WIDTH] {
    let mut state: [AB::Expr; POSEIDON2_WIDTH] = core::array::from_fn(|i| row[i].into());
    ext_mds_expr(&mut state);

    let mut col = 12usize;
    let mut rc_round = 0usize;

    // 4 initial external full rounds
    for _ in 0..POSEIDON2_HALF_F {
        for j in 0..POSEIDON2_WIDTH {
            let rc = AB::Expr::from_u64(poseidon2_round_constant(rc_round, j).0);
            let sbox_out = sbox7(state[j].clone() + rc);
            let w: AB::Expr = row[col].into();
            builder.assert_eq(w.clone(), sbox_out);
            state[j] = w;
            col += 1;
        }
        ext_mds_expr(&mut state);
        rc_round += 1;
    }

    // 22 internal partial rounds (S-box only on lane 0)
    for _ in 0..POSEIDON2_PARTIAL_R {
        let rc = AB::Expr::from_u64(poseidon2_round_constant(rc_round, 0).0);
        let sbox_out = sbox7(state[0].clone() + rc);
        let w: AB::Expr = row[col].into();
        builder.assert_eq(w.clone(), sbox_out);
        state[0] = w;
        col += 1;
        int_mds_expr(&mut state);
        rc_round += 1;
    }

    // 4 terminal external full rounds
    for _ in 0..POSEIDON2_HALF_F {
        for j in 0..POSEIDON2_WIDTH {
            let rc = AB::Expr::from_u64(poseidon2_round_constant(rc_round, j).0);
            let sbox_out = sbox7(state[j].clone() + rc);
            let w: AB::Expr = row[col].into();
            builder.assert_eq(w.clone(), sbox_out);
            state[j] = w;
            col += 1;
        }
        ext_mds_expr(&mut state);
        rc_round += 1;
    }
    debug_assert_eq!(col, POSEIDON2_PERM_COLS);
    state
}

/// Fills one row's `POSEIDON2_PERM_COLS` witness slots matching `eval_poseidon2_perm_row`,
/// returning the 12 output `GoldilocksField` elements.
pub fn fill_poseidon2_perm_row(
    row_out: &mut [Val],
    init_state: [GoldilocksField; POSEIDON2_WIDTH],
) -> [GoldilocksField; POSEIDON2_WIDTH] {
    let mut state = init_state;
    for j in 0..POSEIDON2_WIDTH {
        row_out[j] = to_p3(state[j]);
    }
    apply_external_mds_12(&mut state);

    let mut col = 12usize;
    let mut rc_round = 0usize;

    for _ in 0..POSEIDON2_HALF_F {
        for j in 0..POSEIDON2_WIDTH {
            let rc = poseidon2_round_constant(rc_round, j);
            let s7 = state[j].add(rc).sbox();
            row_out[col] = to_p3(s7);
            state[j] = s7;
            col += 1;
        }
        apply_external_mds_12(&mut state);
        rc_round += 1;
    }

    for _ in 0..POSEIDON2_PARTIAL_R {
        let rc = poseidon2_round_constant(rc_round, 0);
        let s7 = state[0].add(rc).sbox();
        row_out[col] = to_p3(s7);
        state[0] = s7;
        col += 1;
        apply_internal_mds_12(&mut state);
        rc_round += 1;
    }

    for _ in 0..POSEIDON2_HALF_F {
        for j in 0..POSEIDON2_WIDTH {
            let rc = poseidon2_round_constant(rc_round, j);
            let s7 = state[j].add(rc).sbox();
            row_out[col] = to_p3(s7);
            state[j] = s7;
            col += 1;
        }
        apply_external_mds_12(&mut state);
        rc_round += 1;
    }
    debug_assert_eq!(col, POSEIDON2_PERM_COLS);
    state
}
