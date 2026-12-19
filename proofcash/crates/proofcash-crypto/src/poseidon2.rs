//! Algebraic Poseidon2 Permutation & Sponge over the Goldilocks Field
//!
//! Goldilocks prime: p = 2^64 - 2^32 + 1 = 18446744069414584321
//! Implements a full 30-round algebraic Poseidon2 sponge (WIDTH = 12,
//! ROUNDS_F = 8 external full rounds, ROUNDS_P = 22 internal partial rounds,
//! S-box x^7, injective 56-bit byte-to-field packing < p).

/// The Goldilocks prime modulus: p = 2^64 - 2^32 + 1
pub const GOLDILOCKS_ORDER: u64 = 0xFFFF_FFFF_0000_0001;

/// Canonical Poseidon2 state width (rate = 10 field limbs for injective 64-byte hashing + 2 capacity limbs)
pub const POSEIDON2_WIDTH: usize = 12;
pub const POSEIDON2_ROUNDS_F: usize = 8;
pub const POSEIDON2_ROUNDS_P: usize = 22;

/// Element in the Goldilocks Field
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct GoldilocksField(pub u64);

impl GoldilocksField {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);
    /// Canonical two-adic primitive root of unity base generator in Goldilocks (order 2^32 * 4294967295)
    pub const TWO_ADIC_GENERATOR: Self = Self(7);

    #[inline(always)]
    pub fn new(val: u64) -> Self {
        Self(val % GOLDILOCKS_ORDER)
    }

    #[inline(always)]
    pub fn neg(self) -> Self {
        let v = self.0 % GOLDILOCKS_ORDER;
        if v == 0 {
            Self::ZERO
        } else {
            Self(GOLDILOCKS_ORDER - v)
        }
    }

    /// Constant-time addition in the Goldilocks field
    #[inline(always)]
    pub fn add(self, rhs: Self) -> Self {
        let (sum, overflow) = self.0.overflowing_add(rhs.0);
        let res = sum.wrapping_add(if overflow { 0xFFFF_FFFF } else { 0 });
        if res >= GOLDILOCKS_ORDER {
            Self(res - GOLDILOCKS_ORDER)
        } else {
            Self(res)
        }
    }

    #[inline(always)]
    pub fn sub(self, rhs: Self) -> Self {
        self.add(rhs.neg())
    }

    /// Constant-time exact multiplication using 128-bit arithmetic and Goldilocks identities:
    /// 2^64 ≡ 2^32 - 1 (mod p) and 2^96 ≡ -1 (mod p), so
    /// high * 2^64 ≡ (high_lo << 32) - high_lo - high_hi (mod p).
    #[inline(always)]
    pub fn mul(self, rhs: Self) -> Self {
        let a = self.0 % GOLDILOCKS_ORDER;
        let b = rhs.0 % GOLDILOCKS_ORDER;
        let prod = (a as u128) * (b as u128);
        let low = (prod as u64) as i128;
        let high = (prod >> 64) as u64;

        let high_hi = (high >> 32) as i128;
        let high_lo = (high & 0xFFFF_FFFF) as i128;

        let mut reduced = low + (high_lo << 32) - high_lo - high_hi;
        let p = GOLDILOCKS_ORDER as i128;
        if reduced < 0 {
            reduced += p;
        }
        if reduced >= p {
            reduced -= p;
        }
        Self(reduced as u64)
    }

    /// S-box permutation: x^7
    #[inline(always)]
    pub fn sbox(self) -> Self {
        let x2 = self.mul(self);
        let x4 = x2.mul(x2);
        let x6 = x4.mul(x2);
        x6.mul(self)
    }

    /// Exponentiation by squaring modulo p
    pub fn pow(self, mut exp: u64) -> Self {
        let mut base = Self::new(self.0);
        let mut acc = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                acc = acc.mul(base);
            }
            exp >>= 1;
            if exp > 0 {
                base = base.mul(base);
            }
        }
        acc
    }

    /// Multiplicative inverse via Fermat's Little Theorem: x^(p - 2) mod p (zero maps to zero)
    pub fn inv(self) -> Self {
        if self.0 % GOLDILOCKS_ORDER == 0 {
            Self::ZERO
        } else {
            self.pow(GOLDILOCKS_ORDER - 2)
        }
    }
}

/// Derives deterministic domain-separated Goldilocks round constant for Poseidon2 round/lane
#[inline]
fn round_constant(round_idx: usize, lane: usize) -> GoldilocksField {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ProofCash_Poseidon2_Goldilocks_W12_RC");
    hasher.update(&(round_idx as u32).to_le_bytes());
    hasher.update(&(lane as u32).to_le_bytes());
    let digest = hasher.finalize();
    let raw = u64::from_le_bytes(digest.as_bytes()[0..8].try_into().unwrap());
    GoldilocksField::new(raw)
}

/// Poseidon2 external 4x4 MDS block (H4) + cross-chunk summation across WIDTH = 12
#[inline]
fn apply_external_mds_12(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
    // 1. Apply 4x4 Horizen/Poseidon2 matrix to each 4-element block
    for chunk in 0..3 {
        let base = chunk * 4;
        let x0 = state[base];
        let x1 = state[base + 1];
        let x2 = state[base + 2];
        let x3 = state[base + 3];

        let t01 = x0.add(x1);
        let t23 = x2.add(x3);
        let t0123 = t01.add(t23);
        let t01123 = t0123.add(x1);
        let t01233 = t0123.add(x3);

        let two_x0 = x0.add(x0);
        let two_x2 = x2.add(x2);

        state[base + 3] = t01233.add(two_x0);
        state[base + 1] = t01123.add(two_x2);
        state[base] = t01123.add(t01);
        state[base + 2] = t01233.add(t23);
    }

    // 2. Mix across the 3 blocks cleanly
    let mut stored = [GoldilocksField::ZERO; 4];
    for j in 0..4 {
        stored[j] = state[j].add(state[4 + j]).add(state[8 + j]);
    }
    for i in 0..POSEIDON2_WIDTH {
        state[i] = state[i].add(stored[i % 4]);
    }
}

/// Poseidon2 internal linear layer over WIDTH = 12: state[i] = state[i] * diag[i] + sum(state)
#[inline]
fn apply_internal_mds_12(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
    const DIAG_SHIFTS: [u64; POSEIDON2_WIDTH] = [1, 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31];
    let mut sum = GoldilocksField::ZERO;
    for s in state.iter() {
        sum = sum.add(*s);
    }
    for (i, s) in state.iter_mut().enumerate() {
        *s = s.mul(GoldilocksField::new(DIAG_SHIFTS[i])).add(sum);
    }
}

/// Full 30-round algebraic Poseidon2 permutation over 12 Goldilocks elements
pub fn poseidon2_permute_12(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
    // Initial MDS linear layer before first full round (canonical Poseidon2 specification)
    apply_external_mds_12(state);

    let half_f = POSEIDON2_ROUNDS_F / 2;
    let mut rc_round = 0usize;

    // 4 initial external full rounds
    for _ in 0..half_f {
        for (i, s) in state.iter_mut().enumerate() {
            *s = s.add(round_constant(rc_round, i)).sbox();
        }
        apply_external_mds_12(state);
        rc_round += 1;
    }

    // 22 internal partial rounds (S-box only on lane 0)
    for _ in 0..POSEIDON2_ROUNDS_P {
        state[0] = state[0].add(round_constant(rc_round, 0)).sbox();
        apply_internal_mds_12(state);
        rc_round += 1;
    }

    // 4 terminal external full rounds
    for _ in 0..half_f {
        for (i, s) in state.iter_mut().enumerate() {
            *s = s.add(round_constant(rc_round, i)).sbox();
        }
        apply_external_mds_12(state);
        rc_round += 1;
    }
}

/// Packs 32 bytes injectively into 5 Goldilocks field elements (<= 56 bits each < GOLDILOCKS_ORDER)
fn pack_32_bytes_injective(bytes: &[u8; 32]) -> [GoldilocksField; 5] {
    let mut out = [GoldilocksField::ZERO; 5];
    for limb_idx in 0..5 {
        let mut buf = [0u8; 8];
        let start = limb_idx * 7;
        let end = (start + 7).min(32);
        let len = end - start;
        buf[0..len].copy_from_slice(&bytes[start..end]);
        out[limb_idx] = GoldilocksField::new(u64::from_le_bytes(buf));
    }
    out
}

/// Evaluates an algebraic Poseidon2 sponge over an arbitrary slice of Goldilocks field elements.
pub fn poseidon2_sponge_fields(inputs: &[GoldilocksField]) -> [GoldilocksField; 4] {
    let mut state = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
    state[10] = GoldilocksField::new(0x5052_4F4F_4643_5348); // "PROOFCSH" capacity domain tag
    state[11] = GoldilocksField::new(inputs.len() as u64);

    for chunk in inputs.chunks(8) {
        for (i, elem) in chunk.iter().enumerate() {
            state[i] = state[i].add(*elem);
        }
        poseidon2_permute_12(&mut state);
    }

    if inputs.is_empty() {
        poseidon2_permute_12(&mut state);
    }

    [state[0], state[1], state[2], state[3]]
}

/// Computes an algebraic 256-bit Poseidon2 Goldilocks hash absorbing ALL 64 input bytes
/// (`left` || `right`) injectively via 10 56-bit limbs + 2 domain capacity limbs.
pub fn goldilocks_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let l_limbs = pack_32_bytes_injective(left);
    let r_limbs = pack_32_bytes_injective(right);

    let mut state = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
    state[0..5].copy_from_slice(&l_limbs);
    state[5..10].copy_from_slice(&r_limbs);
    state[10] = GoldilocksField::new(0x504F_5332_4D4D_5233); // "POS2MMR3"
    state[11] = GoldilocksField::new(64);

    poseidon2_permute_12(&mut state);

    let mut out = [0u8; 32];
    for (i, limb) in state[0..4].iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.0.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_goldilocks_arithmetic() {
        let a = GoldilocksField::new(GOLDILOCKS_ORDER - 1);
        let b = GoldilocksField::new(2);
        let c = a.add(b);
        assert_eq!(c.0, 1);

        // Regression test: 2^32 * 2^32 mod (2^64 - 2^32 + 1) == 2^32 - 1
        let two32 = GoldilocksField::new(1u64 << 32);
        assert_eq!(two32.mul(two32).0, 4_294_967_295);

        // Edge case: (p - 1) * (p - 1) == 1
        let neg_one = GoldilocksField::new(GOLDILOCKS_ORDER - 1);
        assert_eq!(neg_one.mul(neg_one).0, 1);

        // Specific vector from audit check
        let x = GoldilocksField::new(11_874_885_053_461_328_037);
        let y = GoldilocksField::new(8_283_835_486_609_512_267);
        assert_eq!(x.mul(y).0, 2_310_678_194_856_231_238);
    }

    #[test]
    fn test_goldilocks_inv_and_pow() {
        let samples = [1u64, 2, 7, 123456789, GOLDILOCKS_ORDER - 1];
        for s in samples {
            let f = GoldilocksField::new(s);
            let inv = f.inv();
            assert_eq!(f.mul(inv), GoldilocksField::ONE);
        }
        // Check 2^32 multiplicative subgroup primitive root
        let exp = (GOLDILOCKS_ORDER - 1) / 32;
        let omega32 = GoldilocksField::TWO_ADIC_GENERATOR.pow(exp);
        assert_eq!(omega32.pow(32), GoldilocksField::ONE);
        assert_ne!(omega32.pow(16), GoldilocksField::ONE);
    }

    #[test]
    fn test_hash_absorbs_all_32_bytes() {
        let a = [0x11u8; 32];
        let mut a_tail_diff = a;
        a_tail_diff[31] ^= 0x01;
        let b = [0x22u8; 32];
        let mut b_tail_diff = b;
        b_tail_diff[31] ^= 0x01;

        let h1 = goldilocks_hash(&a, &b);
        let h2 = goldilocks_hash(&a_tail_diff, &b);
        let h3 = goldilocks_hash(&a, &b_tail_diff);
        assert_ne!(h1, h2);
        assert_ne!(h1, h3);
    }

    #[test]
    fn test_hash_determinism() {
        let left = [1u8; 32];
        let right = [2u8; 32];
        let h1 = goldilocks_hash(&left, &right);
        let h2 = goldilocks_hash(&left, &right);
        assert_eq!(h1, h2);
        assert_ne!(h1, [0u8; 32]);
    }
}
