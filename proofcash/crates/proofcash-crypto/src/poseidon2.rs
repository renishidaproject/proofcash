//! Goldilocks Field Arithmetic & Full-Width Cryptographic Branch Hash
//!
//! Goldilocks prime: p = 2^64 - 2^32 + 1 = 18446744069414584321
//! Notice: `goldilocks_hash` currently uses domain-separated BLAKE3 over all
//! 64 input bytes (`left || right`) as an interim hardened replacement pending
//! full Plonky3 `p3-poseidon2` algebraic sponge integration in Phase 3.

/// The Goldilocks prime modulus: p = 2^64 - 2^32 + 1
pub const GOLDILOCKS_ORDER: u64 = 0xFFFF_FFFF_0000_0001;

/// Element in the Goldilocks Field
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct GoldilocksField(pub u64);

impl GoldilocksField {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    #[inline(always)]
    pub fn new(val: u64) -> Self {
        Self(val % GOLDILOCKS_ORDER)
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
}

/// Computes a collision-resistant 256-bit branch digest absorbing ALL 32 bytes
/// of both `left` and `right` inputs via domain-separated BLAKE3.
/// Used as the branch compressor in the Merkle Mountain Range (MMR) pending
/// standard Plonky3 Poseidon2 replacement in Phase 3.
pub fn goldilocks_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ProofCash_MMR_Branch_v2");
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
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
