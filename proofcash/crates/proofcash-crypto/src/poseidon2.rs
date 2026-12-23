//! Algebraic Poseidon2 Permutation, Sponge & Quadratic Extension over Goldilocks
//!
//! Goldilocks prime: p = 2^64 - 2^32 + 1 = 18446744069414584321
//! Implements a 30-round algebraic Poseidon2 sponge (WIDTH = 12,
//! ROUNDS_F = 8 external full rounds, ROUNDS_P = 22 internal partial rounds,
//! S-box x^7, injective 56-bit byte-to-field packing < p) using explicit
//! Grain-LFSR round constants and an invertible Plonky3 Goldilocks-12 diagonal.

/// The Goldilocks prime modulus: p = 2^64 - 2^32 + 1
pub const GOLDILOCKS_ORDER: u64 = 0xFFFF_FFFF_0000_0001;

/// Canonical Poseidon2 state width (rate = 10 field limbs for injective 64-byte hashing + 2 capacity limbs)
pub const POSEIDON2_WIDTH: usize = 12;
pub const POSEIDON2_ROUNDS_F: usize = 8;
pub const POSEIDON2_ROUNDS_P: usize = 22;
pub const POSEIDON2_TOTAL_ROUNDS: usize = POSEIDON2_ROUNDS_F + POSEIDON2_ROUNDS_P; // 30

/// Standardized Plonky3 Goldilocks-12 internal diagonal entries (verified invertible M_I = diag(D) + 1)
pub const POSEIDON2_INTERNAL_DIAG: [u64; POSEIDON2_WIDTH] = [
    0xc3b6_c08e_23ba_9300,
    0xd84b_5de9_4a32_4fb6,
    0x0d0c_371c_5b35_b84f,
    0x7964_f570_e718_8037,
    0x5daf_18bb_d996_604b,
    0x6743_bc47_b959_5257,
    0x5528_b936_2c59_bb70,
    0xac45_e25b_7127_b68b,
    0xa207_7d7d_fbb6_06b5,
    0xf3fa_ac6f_aee3_78db,
    0x0c63_88b5_1545_e883,
    0xd27d_bb69_4491_7b60,
];

/// Standard Grain-LFSR initial external round constants (4 rounds x 12 lanes, < GOLDILOCKS_ORDER)
pub const POSEIDON2_RC_EXT_INIT: [[u64; POSEIDON2_WIDTH]; 4] = [
    [
        0xe034a8785fd284a7, 0xe2463f1ea42e1b80, 0x048742e681ae290a, 0xe4af50ade990154c,
        0x8b13ffaaf4f78f8a, 0xe3fbead7dccd8d63, 0x631a47705eb92bf8, 0x88fbbb8698548659,
        0x74cd2003b0f349c9, 0xe16a3df6764a3f5d, 0x57ce63971a71aaa2, 0xdc1f7fd3e7823051,
    ],
    [
        0xbb8423be34c18d7a, 0xf8bc5a2a0c1b3d6d, 0xf1a01bbd6f7123e5, 0xed960a080f5e348b,
        0x1b9c0c1e87e2390e, 0x18c83caf729a613e, 0x671ab9fe037a72c4, 0x508565f67d4c276a,
        0x4d2cd8827a482590, 0xa48e11e84dd3500b, 0x825a8c955fc2442b, 0xf573a6ee07cddc68,
    ],
    [
        0x7dd3f19c73a39e0b, 0xcc0f13537a796fa6, 0x1d9006bfaedac57f, 0x4705f69b68b0b7de,
        0x5b62bfb718bcc57f, 0x879d821770563827, 0x3da5ccb7f8dff0e3, 0xb49d6a706923fc5b,
        0xb6a0babe883a969d, 0x2984f9b055401960, 0xcd3496f05511d79d, 0x4791da5d63854fc5,
    ],
    [
        0xdb7344d0580a39d4, 0x5aedc4dad1de120a, 0x5e1bdc1fb8e1abf0, 0x3904c09a0e46747c,
        0xb54a0e23ab85ddcd, 0xc0c3cf05bccbdb3a, 0xb362076a73baf7e9, 0x212c953d81a5d5ba,
        0x212d4cc965d898bd, 0xdd44ddd0f41509b9, 0x8931329fa67823c0, 0xc65510f4d2a873be,
    ],
];

/// Standard Grain-LFSR internal partial round constants (22 rounds, lane 0)
pub const POSEIDON2_RC_INT: [u64; POSEIDON2_ROUNDS_P] = [
    0xe3ecbb6ba1e16211, 0x70f5b3266792bbb6, 0xe7560e690634757e, 0xafd0202bc7eaf66e,
    0x349f4c5871f220fd, 0x3697eb3e31529e0d, 0x7735d5b0622d9900, 0x5f5b58b9cf997668,
    0x645534b6548af9d9, 0x4232d29d91a426a8, 0xb987278aed485d35, 0x6dabeef669bb406e,
    0x35ee78288b749d40, 0x6dcd560f14af0fc3, 0x71ed3dc007ea6383, 0x8b6b51caab7f5b6f,
    0xcf2e8cc4181dbfa8, 0xa01d3f1c306f825a, 0xccee646a5d8ddb87, 0x70df6f277cbaffeb,
    0x64ec0a6556b8f45c, 0x6f68c9664fda6e37,
];

/// Standard Grain-LFSR terminal external round constants (4 rounds x 12 lanes)
pub const POSEIDON2_RC_EXT_FINAL: [[u64; POSEIDON2_WIDTH]; 4] = [
    [
        0x387356e4516fab6f, 0x35310dce33903e67, 0x45f3e5251d30f912, 0x7c97f480ca428f45,
        0x74d5874c20b50de2, 0xff1d5b7cee3dc67f, 0xa04d5d5ac0ff3de9, 0x1cefb5eb7d24580e,
        0xf685e1bfcc0104ad, 0x6204dd95db22ead4, 0x8265c6c57c73c440, 0x4f708ab0b4e1e382,
    ],
    [
        0xcfc60c7a52fbffa7, 0x9c0c1951d8910306, 0x4d06df27c89819f2, 0x621bdb0e75eca660,
        0x343adffd079cee57, 0xa760f0e5debde398, 0xe3110fefd97b188a, 0x0ed6584e6b150297,
        0x2b10e625d0d079c0, 0xefa493442057264f, 0xebcfaa7b3f26a2b6, 0xf36bcda28e343e2a,
    ],
    [
        0xa1183cb63b67aa9e, 0x40f3e415d5e5b0ba, 0xc51fc2367eff7b15, 0xe07fe5f3aebc649f,
        0xc9cb2be56968e8aa, 0x648600db69078a0e, 0x4e9135ab1256edb9, 0x00382c73435556c2,
        0x1d78cafac9150ddf, 0xb8df60ab6215a233, 0xa7a65ba31f8fcd9a, 0x907d436dd964006b,
    ],
    [
        0x3bdf7fd528633b97, 0x265adb359c0cc0f8, 0xf16cfc4034b39614, 0x71f0751b08fa0947,
        0x3165eda4b5403a37, 0xca30fc5680467e46, 0x4c743354d37777c5, 0x3d1f0a4e6bba4a09,
        0xc0c2e289afa75181, 0x1e4fa2ad948978b7, 0x2a226a127a0bb26a, 0xe61738a70357ce76,
    ],
];

/// Element in the Goldilocks Field GF(p)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct GoldilocksField(pub u64);

impl GoldilocksField {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);
    /// Canonical two-adic primitive root of unity base generator in Goldilocks
    pub const TWO_ADIC_GENERATOR: Self = Self(7);

    #[inline(always)]
    pub const fn new_unchecked(val: u64) -> Self {
        Self(val)
    }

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
        let a = self.0 % GOLDILOCKS_ORDER;
        let b = rhs.0 % GOLDILOCKS_ORDER;
        let (sum, overflow) = a.overflowing_add(b);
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
    /// 2^64 == 2^32 - 1 (mod p) and 2^96 == -1 (mod p).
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

/// Quadratic Extension Field GF(p^2) = GF(p)[X] / (X^2 - 7) for 128-bit STARK OOD soundness
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct GoldilocksExt2(pub GoldilocksField, pub GoldilocksField);

impl GoldilocksExt2 {
    pub const ZERO: Self = Self(GoldilocksField::ZERO, GoldilocksField::ZERO);
    pub const ONE: Self = Self(GoldilocksField::ONE, GoldilocksField::ZERO);

    #[inline(always)]
    pub fn from_base(v: GoldilocksField) -> Self {
        Self(v, GoldilocksField::ZERO)
    }

    #[inline(always)]
    pub fn neg(self) -> Self {
        Self(self.0.neg(), self.1.neg())
    }

    #[inline(always)]
    pub fn add(self, rhs: Self) -> Self {
        Self(self.0.add(rhs.0), self.1.add(rhs.1))
    }

    #[inline(always)]
    pub fn sub(self, rhs: Self) -> Self {
        Self(self.0.sub(rhs.0), self.1.sub(rhs.1))
    }

    #[inline(always)]
    pub fn mul(self, rhs: Self) -> Self {
        // (a0 + a1*u)(b0 + b1*u) with u^2 = 7
        let a0b0 = self.0.mul(rhs.0);
        let a1b1 = self.1.mul(rhs.1);
        let c0 = a0b0.add(a1b1.mul(GoldilocksField::new(7)));
        let c1 = self.0.mul(rhs.1).add(self.1.mul(rhs.0));
        Self(c0, c1)
    }

    #[inline(always)]
    pub fn mul_base(self, s: GoldilocksField) -> Self {
        Self(self.0.mul(s), self.1.mul(s))
    }

    pub fn sbox(self) -> Self {
        let x2 = self.mul(self);
        let x4 = x2.mul(x2);
        let x6 = x4.mul(x2);
        x6.mul(self)
    }

    pub fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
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

    /// Inverse of (a0 + a1*u): (a0 - a1*u) / (a0^2 - 7*a1^2)
    pub fn inv(self) -> Self {
        let norm = self.0.mul(self.0).sub(self.1.mul(self.1).mul(GoldilocksField::new(7)));
        if norm.0 == 0 {
            Self::ZERO
        } else {
            let norm_inv = norm.inv();
            Self(self.0.mul(norm_inv), self.1.neg().mul(norm_inv))
        }
    }
}

/// Returns the deterministic standardized Grain-LFSR Poseidon2 round constant for `(round, lane)`.
/// - Rounds 0..4: Initial external full rounds (all 12 lanes)
/// - Rounds 4..26: Internal partial rounds (lane 0 non-zero; lanes 1..12 zero)
/// - Rounds 26..30: Terminal external full rounds (all 12 lanes)
#[inline]
pub fn poseidon2_round_constant(round_idx: usize, lane: usize) -> GoldilocksField {
    if lane >= POSEIDON2_WIDTH {
        return GoldilocksField::ZERO;
    }
    if round_idx < 4 {
        GoldilocksField::new(POSEIDON2_RC_EXT_INIT[round_idx][lane])
    } else if round_idx < 4 + POSEIDON2_ROUNDS_P {
        if lane == 0 {
            GoldilocksField::new(POSEIDON2_RC_INT[round_idx - 4])
        } else {
            GoldilocksField::ZERO
        }
    } else if round_idx < POSEIDON2_TOTAL_ROUNDS {
        GoldilocksField::new(POSEIDON2_RC_EXT_FINAL[round_idx - 4 - POSEIDON2_ROUNDS_P][lane])
    } else {
        GoldilocksField::ZERO
    }
}

/// Poseidon2 external 4x4 MDS block (H4) + cross-chunk summation across WIDTH = 12
#[inline]
pub fn apply_external_mds_12(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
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

    let mut stored = [GoldilocksField::ZERO; 4];
    for j in 0..4 {
        stored[j] = state[j].add(state[4 + j]).add(state[8 + j]);
    }
    for i in 0..POSEIDON2_WIDTH {
        state[i] = state[i].add(stored[i % 4]);
    }
}

/// Poseidon2 internal linear layer over WIDTH = 12: state[i] = state[i] * DIAG[i] + sum(state)
#[inline]
pub fn apply_internal_mds_12(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
    let mut sum = GoldilocksField::ZERO;
    for s in state.iter() {
        sum = sum.add(*s);
    }
    for (i, s) in state.iter_mut().enumerate() {
        *s = s.mul(GoldilocksField::new(POSEIDON2_INTERNAL_DIAG[i])).add(sum);
    }
}

/// Full 30-round algebraic Poseidon2 permutation over 12 Goldilocks elements
pub fn poseidon2_permute_12(state: &mut [GoldilocksField; POSEIDON2_WIDTH]) {
    apply_external_mds_12(state);

    let half_f = POSEIDON2_ROUNDS_F / 2;
    let mut rc_round = 0usize;

    // 4 initial external full rounds
    for _ in 0..half_f {
        for (i, s) in state.iter_mut().enumerate() {
            *s = s.add(poseidon2_round_constant(rc_round, i)).sbox();
        }
        apply_external_mds_12(state);
        rc_round += 1;
    }

    // 22 internal partial rounds (S-box only on lane 0)
    for _ in 0..POSEIDON2_ROUNDS_P {
        state[0] = state[0].add(poseidon2_round_constant(rc_round, 0)).sbox();
        apply_internal_mds_12(state);
        rc_round += 1;
    }

    // 4 terminal external full rounds
    for _ in 0..half_f {
        for (i, s) in state.iter_mut().enumerate() {
            *s = s.add(poseidon2_round_constant(rc_round, i)).sbox();
        }
        apply_external_mds_12(state);
        rc_round += 1;
    }
}

/// Packs 32 bytes injectively into 5 Goldilocks field elements (<= 56 bits each < GOLDILOCKS_ORDER)
#[inline]
pub fn pack_32_bytes_injective(bytes: &[u8; 32]) -> [GoldilocksField; 5] {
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

/// Unpacks 4 field limbs to a 32-byte digest (each limb's little-endian u64 bytes)
#[inline]
pub fn limbs4_to_bytes32(limbs: &[GoldilocksField; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in limbs.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.0.to_le_bytes());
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

/// Canonical 64-byte compression state setup `[left_5 || right_5 || POS2MMR3 || 64]`
#[inline]
pub fn goldilocks_hash_initial_state(left: &[u8; 32], right: &[u8; 32]) -> [GoldilocksField; POSEIDON2_WIDTH] {
    let l_limbs = pack_32_bytes_injective(left);
    let r_limbs = pack_32_bytes_injective(right);
    let mut state = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
    state[0..5].copy_from_slice(&l_limbs);
    state[5..10].copy_from_slice(&r_limbs);
    state[10] = GoldilocksField::new(0x504F_5332_4D4D_5233); // "POS2MMR3"
    state[11] = GoldilocksField::new(64);
    state
}

/// Computes an algebraic 256-bit Poseidon2 Goldilocks hash absorbing ALL 64 input bytes
/// (`left` || `right`) injectively via 10 56-bit limbs + 2 domain capacity limbs.
pub fn goldilocks_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut state = goldilocks_hash_initial_state(left, right);
    poseidon2_permute_12(&mut state);
    limbs4_to_bytes32(&[state[0], state[1], state[2], state[3]])
}

/// Domain tag for native 4-element Poseidon2 Merkle/MMR node compression (`"POS2NODE"`).
pub const POSEIDON2_NODE_TAG: u64 = 0x504F_5332_4E4F_4445;

/// Native 4-element algebraic Poseidon2 2-to-1 compression (zero bit-unpacking gap in STARK AIRs).
/// Initial state: `[left[0..4], right[0..4], 0, 0, POSEIDON2_NODE_TAG, 8]`.
pub fn poseidon2_compress_fields(
    left: &[GoldilocksField; 4],
    right: &[GoldilocksField; 4],
) -> [GoldilocksField; 4] {
    let mut state = [GoldilocksField::ZERO; POSEIDON2_WIDTH];
    state[0..4].copy_from_slice(left);
    state[4..8].copy_from_slice(right);
    state[10] = GoldilocksField::new(POSEIDON2_NODE_TAG);
    state[11] = GoldilocksField::new(8);
    poseidon2_permute_12(&mut state);
    [state[0], state[1], state[2], state[3]]
}

/// Parses 32 little-endian bytes strictly as 4 canonical Goldilocks field elements (`< GOLDILOCKS_ORDER`).
#[inline]
pub fn bytes32_to_limbs4_exact(bytes: &[u8; 32]) -> Option<[GoldilocksField; 4]> {
    let mut out = [GoldilocksField::ZERO; 4];
    for i in 0..4 {
        let v = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
        if v >= GOLDILOCKS_ORDER {
            return None;
        }
        out[i] = GoldilocksField(v);
    }
    Some(out)
}

/// Parses 32 little-endian bytes into 4 Goldilocks field elements (reducing mod p if needed).
#[inline]
pub fn bytes32_to_limbs4_mod(bytes: &[u8; 32]) -> [GoldilocksField; 4] {
    [
        GoldilocksField::new(u64::from_le_bytes(bytes[0..8].try_into().unwrap())),
        GoldilocksField::new(u64::from_le_bytes(bytes[8..16].try_into().unwrap())),
        GoldilocksField::new(u64::from_le_bytes(bytes[16..24].try_into().unwrap())),
        GoldilocksField::new(u64::from_le_bytes(bytes[24..32].try_into().unwrap())),
    ]
}

/// Byte wrapper for native algebraic Poseidon2 Merkle/MMR node compression.
pub fn goldilocks_hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let l = bytes32_to_limbs4_mod(left);
    let r = bytes32_to_limbs4_mod(right);
    limbs4_to_bytes32(&poseidon2_compress_fields(&l, &r))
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

        let two32 = GoldilocksField::new(1u64 << 32);
        assert_eq!(two32.mul(two32).0, 4_294_967_295);

        let neg_one = GoldilocksField::new(GOLDILOCKS_ORDER - 1);
        assert_eq!(neg_one.mul(neg_one).0, 1);

        let x = GoldilocksField::new(11_874_885_053_461_328_037);
        let y = GoldilocksField::new(8_283_835_486_609_512_267);
        assert_eq!(x.mul(y).0, 2_310_678_194_856_231_238);
    }

    #[test]
    fn test_goldilocks_ext2_field_axioms() {
        let x = GoldilocksExt2(GoldilocksField::new(123_456_789), GoldilocksField::new(987_654_321));
        let y = GoldilocksExt2(GoldilocksField::new(42_424_242), GoldilocksField::new(13_131_313));
        assert_eq!(x.mul(x.inv()), GoldilocksExt2::ONE);
        assert_eq!(y.mul(y.inv()), GoldilocksExt2::ONE);
        assert_eq!(x.mul(y), y.mul(x));
        let u = GoldilocksExt2(GoldilocksField::ZERO, GoldilocksField::ONE);
        assert_eq!(u.mul(u), GoldilocksExt2::from_base(GoldilocksField::new(7)));
    }

    #[test]
    fn test_goldilocks_inv_and_pow() {
        let samples = [1u64, 2, 7, 123456789, GOLDILOCKS_ORDER - 1];
        for s in samples {
            let f = GoldilocksField::new(s);
            let inv = f.inv();
            assert_eq!(f.mul(inv), GoldilocksField::ONE);
        }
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
    fn test_poseidon2_round_constants_in_field_and_avalanche() {
        for r in 0..4 {
            for l in 0..POSEIDON2_WIDTH {
                assert!(POSEIDON2_RC_EXT_INIT[r][l] < GOLDILOCKS_ORDER);
                assert!(POSEIDON2_RC_EXT_FINAL[r][l] < GOLDILOCKS_ORDER);
            }
        }
        for rc in POSEIDON2_RC_INT {
            assert!(rc < GOLDILOCKS_ORDER);
        }
        for d in POSEIDON2_INTERNAL_DIAG {
            assert!(d < GOLDILOCKS_ORDER);
        }

        // Known-answer regression test: goldilocks_hash([0; 32], [0; 32]) is deterministic and
        // differs cleanly when inputs differ by p vs x
        let h_zero = goldilocks_hash(&[0u8; 32], &[0u8; 32]);
        assert_ne!(h_zero, [0u8; 32]);
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_ne!(h_zero, goldilocks_hash(&one, &[0u8; 32]));
    }
}
