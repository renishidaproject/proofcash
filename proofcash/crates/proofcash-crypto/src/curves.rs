//! Two-Tier Enclave Delegation & Real Elliptic-Curve Primitives
//!
//! Tier 1: Hardware Enclave (Secp256r1 / NIST P-256) verifies real ECDSA signatures.
//! Tier 2: Genuine Twisted Edwards BabyJubjub curve arithmetic over BN254 Fr
//!         and Schnorr verification `[s]B == R + [c]PK`.

use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Real BN254 Fr & BabyJubjub Twisted Edwards Curve Arithmetic
// ---------------------------------------------------------------------------

/// BN254 scalar field modulus p (base field for BabyJubjub)
const BJJ_MOD_P: [u64; 4] = [
    0x43e1_f593_f000_0001,
    0x2833_e848_79b9_7091,
    0xb850_45b6_8181_585d,
    0x3064_4e72_e131_a029,
];

/// p - 2 for Fermat inversion over BN254 Fr
const BJJ_P_MINUS_2: [u64; 4] = [
    0x43e1_f593_efff_ffff,
    0x2833_e848_79b9_7091,
    0xb850_45b6_8181_585d,
    0x3064_4e72_e131_a029,
];

/// Prime subgroup order l of BabyJubjub (|E| = 8 * l)
const BJJ_SUBGROUP_L: [u64; 4] = [
    0x6772_97dc_3921_26f1,
    0xab3e_edb8_3920_ee0a,
    0x370a_08b6_d030_2b0b,
    0x060c_89ce_5c26_3405,
];

/// Base generator B_x (prime subgroup generator)
const BJJ_GEN_X: [u64; 4] = [
    0x2893_f3f6_bb95_7051,
    0x2ab8_d801_0534_e0b6,
    0x4eac_b2e0_9d62_77c1,
    0x0bb7_7a6a_d63e_739b,
];

/// Base generator B_y (prime subgroup generator)
const BJJ_GEN_Y: [u64; 4] = [
    0x4b3c_257a_872d_7d8b,
    0xfce0_051f_b9e1_3377,
    0x2557_2e1c_d16b_f9ed,
    0x2579_7203_f7a0_b249,
];

/// Tonelli-Shanks constants for p - 1 = 2^28 * T
const BJJ_TS_T: [u64; 4] = [
    0x9b97_0914_3e1f_593f,
    0x1815_85d2_833e_8487,
    0x131a_029b_8504_5b68,
    0x0000_0003_0644_e72e,
];

/// Tonelli-Shanks root c = 5^T mod p
const BJJ_TS_C: [u64; 4] = [
    0x9bd6_1b6e_725b_19f0,
    0x402d_111e_4111_2ed4,
    0x00e0_a7eb_8ef6_2abc,
    0x2a3c_09f0_a58a_7e85,
];

const BJJ_A: u64 = 168_700;
const BJJ_D: u64 = 168_696;

#[inline]
fn ge_limbs(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

#[inline]
fn add_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry != 0)
}

#[inline]
fn sub_raw(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    for i in 0..4 {
        let lhs = a[i] as u128;
        let rhs = (b[i] as u128) + borrow;
        if lhs >= rhs {
            out[i] = (lhs - rhs) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + lhs - rhs) as u64;
            borrow = 1;
        }
    }
    out
}

/// Element in BN254 Fr (modulo `BJJ_MOD_P`)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct BjjFe(pub [u64; 4]);

impl BjjFe {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);

    pub fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0]).reduce()
    }

    pub fn from_le_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let limbs = [
            u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        ];
        if ge_limbs(&limbs, &BJJ_MOD_P) {
            None
        } else {
            Some(Self(limbs))
        }
    }

    pub fn from_bytes_mod_p(bytes: &[u8; 32]) -> Self {
        let limbs = [
            u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        ];
        // Clear top 3 bits to ensure fast bounded reduction mod p (< 8*p)
        Self([limbs[0], limbs[1], limbs[2], limbs[3] & 0x1FFF_FFFF_FFFF_FFFF]).reduce()
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let r = self.reduce();
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&r.0[i].to_le_bytes());
        }
        out
    }

    #[inline]
    fn reduce(mut self) -> Self {
        while ge_limbs(&self.0, &BJJ_MOD_P) {
            self.0 = sub_raw(&self.0, &BJJ_MOD_P);
        }
        self
    }

    pub fn add(self, rhs: Self) -> Self {
        let (s, c) = add_raw(&self.0, &rhs.0);
        if c || ge_limbs(&s, &BJJ_MOD_P) {
            Self(sub_raw(&s, &BJJ_MOD_P))
        } else {
            Self(s)
        }
    }

    pub fn sub(self, rhs: Self) -> Self {
        if ge_limbs(&self.0, &rhs.0) {
            Self(sub_raw(&self.0, &rhs.0))
        } else {
            let diff = sub_raw(&BJJ_MOD_P, &rhs.0);
            Self(add_raw(&self.0, &diff).0)
        }
    }

    pub fn neg(self) -> Self {
        if self == Self::ZERO {
            Self::ZERO
        } else {
            Self(sub_raw(&BJJ_MOD_P, &self.0))
        }
    }

    /// 512-bit schoolbook product + binary long division mod `BJJ_MOD_P`
    pub fn mul(self, rhs: Self) -> Self {
        let mut prod = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let acc = (prod[i + j] as u128)
                    + (self.0[i] as u128) * (rhs.0[j] as u128)
                    + carry;
                prod[i + j] = acc as u64;
                carry = acc >> 64;
            }
            prod[i + 4] = carry as u64;
        }

        // Shift-and-subtract Barrett-free exact bit reduction of 512-bit product mod p
        let mut rem = [0u64; 4];
        for bit_idx in (0..512).rev() {
            // rem = (rem << 1) | bit(prod, bit_idx)
            let carry_top = (rem[3] >> 63) & 1;
            rem[3] = (rem[3] << 1) | (rem[2] >> 63);
            rem[2] = (rem[2] << 1) | (rem[1] >> 63);
            rem[1] = (rem[1] << 1) | (rem[0] >> 63);
            let bit = (prod[bit_idx / 64] >> (bit_idx % 64)) & 1;
            rem[0] = (rem[0] << 1) | bit;
            if carry_top != 0 || ge_limbs(&rem, &BJJ_MOD_P) {
                rem = sub_raw(&rem, &BJJ_MOD_P);
            }
        }
        Self(rem)
    }

    pub fn pow_limbs(self, exp: &[u64; 4]) -> Self {
        let mut acc = Self::ONE;
        let mut base = self;
        for limb in 0..4 {
            for bit in 0..64 {
                if (exp[limb] >> bit) & 1 == 1 {
                    acc = acc.mul(base);
                }
                base = base.mul(base);
            }
        }
        acc
    }

    pub fn inv(self) -> Self {
        if self == Self::ZERO {
            Self::ZERO
        } else {
            self.pow_limbs(&BJJ_P_MINUS_2)
        }
    }

    /// Tonelli-Shanks square root modulo `BJJ_MOD_P`
    pub fn sqrt(self) -> Option<Self> {
        if self == Self::ZERO {
            return Some(Self::ZERO);
        }
        let mut r = self.pow_limbs(&{
            // (T + 1) / 2
            let mut t1 = add_raw(&BJJ_TS_T, &[1, 0, 0, 0]).0;
            t1[0] = (t1[0] >> 1) | (t1[1] << 63);
            t1[1] = (t1[1] >> 1) | (t1[2] << 63);
            t1[2] = (t1[2] >> 1) | (t1[3] << 63);
            t1[3] >>= 1;
            t1
        });
        let mut t = self.pow_limbs(&BJJ_TS_T);
        let mut c = Self(BJJ_TS_C);
        let mut m = 28u32;

        while t != Self::ONE {
            let mut i = 1u32;
            let mut tt = t.mul(t);
            while tt != Self::ONE {
                tt = tt.mul(tt);
                i += 1;
                if i >= m {
                    return None;
                }
            }
            let mut b = c;
            for _ in 0..(m - i - 1) {
                b = b.mul(b);
            }
            r = r.mul(b);
            c = b.mul(b);
            t = t.mul(c);
            m = i;
        }

        if r.mul(r) == self {
            Some(r)
        } else {
            None
        }
    }

    #[inline]
    pub fn is_odd(self) -> bool {
        (self.0[0] & 1) == 1
    }
}

/// Scalar modulo BabyJubjub prime subgroup order `l` (`BJJ_SUBGROUP_L`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BjjScalar(pub [u64; 4]);

impl BjjScalar {
    pub fn reduce_bytes_mod_l(bytes: &[u8; 32]) -> Self {
        let mut rem = [0u64; 4];
        for bit_idx in (0..256).rev() {
            let carry = (rem[3] >> 63) & 1;
            rem[3] = (rem[3] << 1) | (rem[2] >> 63);
            rem[2] = (rem[2] << 1) | (rem[1] >> 63);
            rem[1] = (rem[1] << 1) | (rem[0] >> 63);
            let byte = bytes[bit_idx / 8];
            let bit = ((byte >> (bit_idx % 8)) & 1) as u64;
            rem[0] = (rem[0] << 1) | bit;
            if carry != 0 || ge_limbs(&rem, &BJJ_SUBGROUP_L) {
                rem = sub_raw(&rem, &BJJ_SUBGROUP_L);
            }
        }
        Self(rem)
    }

    pub fn from_le_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let limbs = [
            u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        ];
        if ge_limbs(&limbs, &BJJ_SUBGROUP_L) {
            None
        } else {
            Some(Self(limbs))
        }
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn add_mod_l(self, rhs: Self) -> Self {
        let (s, c) = add_raw(&self.0, &rhs.0);
        if c || ge_limbs(&s, &BJJ_SUBGROUP_L) {
            Self(sub_raw(&s, &BJJ_SUBGROUP_L))
        } else {
            Self(s)
        }
    }

    pub fn mul_mod_l(self, rhs: Self) -> Self {
        let mut prod = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let acc = (prod[i + j] as u128)
                    + (self.0[i] as u128) * (rhs.0[j] as u128)
                    + carry;
                prod[i + j] = acc as u64;
                carry = acc >> 64;
            }
            prod[i + 4] = carry as u64;
        }
        let mut rem = [0u64; 4];
        for bit_idx in (0..512).rev() {
            let carry = (rem[3] >> 63) & 1;
            rem[3] = (rem[3] << 1) | (rem[2] >> 63);
            rem[2] = (rem[2] << 1) | (rem[1] >> 63);
            rem[1] = (rem[1] << 1) | (rem[0] >> 63);
            let bit = (prod[bit_idx / 64] >> (bit_idx % 64)) & 1;
            rem[0] = (rem[0] << 1) | bit;
            if carry != 0 || ge_limbs(&rem, &BJJ_SUBGROUP_L) {
                rem = sub_raw(&rem, &BJJ_SUBGROUP_L);
            }
        }
        Self(rem)
    }
}

/// Affine Twisted Edwards point on BabyJubjub (`a*x^2 + y^2 == 1 + d*x^2*y^2 mod Fr`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BjjPoint {
    pub x: BjjFe,
    pub y: BjjFe,
}

impl BjjPoint {
    pub fn identity() -> Self {
        Self {
            x: BjjFe::ZERO,
            y: BjjFe::ONE,
        }
    }

    pub fn generator() -> Self {
        Self {
            x: BjjFe(BJJ_GEN_X),
            y: BjjFe(BJJ_GEN_Y),
        }
    }

    pub fn is_on_curve(self) -> bool {
        let a = BjjFe::from_u64(BJJ_A);
        let d = BjjFe::from_u64(BJJ_D);
        let x2 = self.x.mul(self.x);
        let y2 = self.y.mul(self.y);
        let lhs = a.mul(x2).add(y2);
        let rhs = BjjFe::ONE.add(d.mul(x2).mul(y2));
        lhs == rhs
    }

    pub fn add(self, rhs: Self) -> Self {
        let a = BjjFe::from_u64(BJJ_A);
        let d = BjjFe::from_u64(BJJ_D);
        let x1y2 = self.x.mul(rhs.y);
        let y1x2 = self.y.mul(rhs.x);
        let x1x2 = self.x.mul(rhs.x);
        let y1y2 = self.y.mul(rhs.y);
        let dx1x2y1y2 = d.mul(x1x2).mul(y1y2);
        let num_x = x1y2.add(y1x2);
        let den_x = BjjFe::ONE.add(dx1x2y1y2);
        let num_y = y1y2.sub(a.mul(x1x2));
        let den_y = BjjFe::ONE.sub(dx1x2y1y2);
        Self {
            x: num_x.mul(den_x.inv()),
            y: num_y.mul(den_y.inv()),
        }
    }

    pub fn scalar_mul(self, s: BjjScalar) -> Self {
        // Projective Twisted Edwards (X : Y : Z) with zero inversions inside the loop
        let a = BjjFe::from_u64(BJJ_A);
        let d = BjjFe::from_u64(BJJ_D);

        let proj_add = |p1: (BjjFe, BjjFe, BjjFe), p2: (BjjFe, BjjFe, BjjFe)| -> (BjjFe, BjjFe, BjjFe) {
            let (x1, y1, z1) = p1;
            let (x2, y2, z2) = p2;
            let ca = z1.mul(z2);
            let cb = ca.mul(ca);
            let cc = x1.mul(x2);
            let cd = y1.mul(y2);
            let ce = d.mul(cc).mul(cd);
            let cf = cb.sub(ce);
            let cg = cb.add(ce);
            let x3 = ca.mul(cf).mul(x1.add(y1).mul(x2.add(y2)).sub(cc).sub(cd));
            let y3 = ca.mul(cg).mul(cd.sub(a.mul(cc)));
            let z3 = cf.mul(cg);
            (x3, y3, z3)
        };

        let proj_double = |p: (BjjFe, BjjFe, BjjFe)| -> (BjjFe, BjjFe, BjjFe) {
            let (x1, y1, z1) = p;
            let cb = x1.add(y1);
            let cb2 = cb.mul(cb);
            let cc = x1.mul(x1);
            let cd = y1.mul(y1);
            let ce = a.mul(cc);
            let cf = ce.add(cd);
            let ch = z1.mul(z1);
            let cj = cf.sub(ch.add(ch));
            let x3 = cb2.sub(cc).sub(cd).mul(cj);
            let y3 = cf.mul(ce.sub(cd));
            let z3 = cf.mul(cj);
            (x3, y3, z3)
        };

        let mut acc = (BjjFe::ZERO, BjjFe::ONE, BjjFe::ONE);
        let mut base = (self.x, self.y, BjjFe::ONE);
        for limb in 0..4 {
            for bit in 0..64 {
                if (s.0[limb] >> bit) & 1 == 1 {
                    acc = proj_add(acc, base);
                }
                base = proj_double(base);
            }
        }
        let z_inv = acc.2.inv();
        Self {
            x: acc.0.mul(z_inv),
            y: acc.1.mul(z_inv),
        }
    }

    /// Compresses `(x, y)` into 32 bytes: `y` little-endian with `x` parity stored in bit 255
    /// (safe because `BJJ_MOD_P < 2^254`, so bits 254 and 255 of `y` are always 0).
    pub fn compress(self) -> [u8; 32] {
        let mut bytes = self.y.to_le_bytes();
        if self.x.is_odd() {
            bytes[31] |= 0x80;
        }
        bytes
    }

    pub fn decompress(bytes: &[u8; 32]) -> Option<Self> {
        let sign_bit = (bytes[31] & 0x80) != 0;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7F;
        let y = BjjFe::from_le_bytes(&y_bytes)?;
        let y2 = y.mul(y);
        let num = BjjFe::ONE.sub(y2);
        let den = BjjFe::from_u64(BJJ_A).sub(BjjFe::from_u64(BJJ_D).mul(y2));
        if den == BjjFe::ZERO {
            return None;
        }
        let x2 = num.mul(den.inv());
        let mut x = x2.sqrt()?;
        if x.is_odd() != sign_bit {
            x = x.neg();
        }
        let pt = Self { x, y };
        if pt.is_on_curve() {
            Some(pt)
        } else {
            None
        }
    }
}

fn schnorr_challenge(r_bytes: &[u8; 32], pk_bytes: &[u8; 32], msg: &[u8; 32]) -> BjjScalar {
    let mut h = Sha256::new();
    h.update(b"ProofCash_BJJ_Schnorr_v1");
    h.update(r_bytes);
    h.update(pk_bytes);
    h.update(msg);
    let digest: [u8; 32] = h.finalize().into();
    let mut c = BjjScalar::reduce_bytes_mod_l(&digest);
    if c.is_zero() {
        c = BjjScalar([1, 0, 0, 0]);
    }
    c
}

/// An ephemeral, ZK-native BabyJubjub keypair backed by real Twisted Edwards scalar multiplication
#[derive(Clone, Debug)]
pub struct BabyJubjubKeypair {
    pub secret_scalar: [u8; 32],
    pub public_point: [u8; 32],
}

impl BabyJubjubKeypair {
    pub fn generate_deterministic(seed: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"ProofCash_BabyJubjub_Seed_v2");
        hasher.update(seed);
        let raw_sk: [u8; 32] = hasher.finalize().into();
        let mut sk = BjjScalar::reduce_bytes_mod_l(&raw_sk);
        if sk.is_zero() {
            sk = BjjScalar([1, 0, 0, 0]);
        }
        let pk_pt = BjjPoint::generator().scalar_mul(sk);
        Self {
            secret_scalar: sk.to_le_bytes(),
            public_point: pk_pt.compress(),
        }
    }

    /// Generates a real BabyJubjub Schnorr signature `(R_compressed(32) || s(32))`
    pub fn sign_message(&self, message: &[u8; 32]) -> [u8; 64] {
        let sk = BjjScalar::reduce_bytes_mod_l(&self.secret_scalar);
        let mut r_hash = Sha256::new();
        r_hash.update(b"ProofCash_BJJ_Nonce_v1");
        r_hash.update(&self.secret_scalar);
        r_hash.update(message);
        let r_digest: [u8; 32] = r_hash.finalize().into();
        let mut r = BjjScalar::reduce_bytes_mod_l(&r_digest);
        if r.is_zero() {
            r = BjjScalar([1, 0, 0, 0]);
        }
        let r_point = BjjPoint::generator().scalar_mul(r);
        let r_bytes = r_point.compress();
        let c = schnorr_challenge(&r_bytes, &self.public_point, message);
        let s = r.add_mod_l(c.mul_mod_l(sk));

        let mut sig = [0u8; 64];
        sig[0..32].copy_from_slice(&r_bytes);
        sig[32..64].copy_from_slice(&s.to_le_bytes());
        sig
    }
}

/// Verifies a real BabyJubjub Schnorr signature `[s]B == R + [c]PK`.
/// Rejects identity points, off-curve points, out-of-range scalars, and any forged signature.
pub fn verify_babyjubjub_schnorr(
    public_point: &[u8; 32],
    message: &[u8; 32],
    sig: &[u8; 64],
) -> bool {
    let Some(pk) = BjjPoint::decompress(public_point) else {
        return false;
    };
    if pk == BjjPoint::identity() {
        return false;
    }
    let r_bytes: [u8; 32] = sig[0..32].try_into().unwrap();
    let s_bytes: [u8; 32] = sig[32..64].try_into().unwrap();
    let Some(r_pt) = BjjPoint::decompress(&r_bytes) else {
        return false;
    };
    if r_pt == BjjPoint::identity() {
        return false;
    }
    let Some(s) = BjjScalar::from_le_bytes(&s_bytes) else {
        return false;
    };
    if s.is_zero() {
        return false;
    }
    let c = schnorr_challenge(&r_bytes, public_point, message);
    let lhs = BjjPoint::generator().scalar_mul(s);
    let rhs = r_pt.add(pk.scalar_mul(c));
    lhs == rhs
}

/// Verifies a compressed 33-byte NIST P-256 public key and DER ECDSA signature over `message`.
pub fn verify_p256_der_compressed(pubkey33: &[u8; 33], message: &[u8], der_sig: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_sec1_bytes(pubkey33) else {
        return false;
    };
    let Ok(sig) = Signature::from_der(der_sig) else {
        return false;
    };
    vk.verify(message, &sig).is_ok()
}

/// Signed certificate authorizing an ephemeral session key & post-quantum hash-lock root
#[derive(Clone, Debug)]
pub struct DelegationCertificate {
    pub enclave_root_pubkey: Vec<u8>,
    pub session_pubkey: [u8; 32],
    pub pq_hash_root: Option<[u8; 32]>,
    pub network_id: String,
    pub expiration_height: u64,
    pub enclave_signature: Vec<u8>,
}

pub const MAINNET_NETWORK_ID: &str = "mainnet";
pub const TESTNET_NETWORK_ID: &str = "testnet";

pub fn address_prefix_for_network(network_id: &str) -> &'static str {
    if network_id.eq_ignore_ascii_case(TESTNET_NETWORK_ID) {
        "tpc1q"
    } else {
        "pc1q"
    }
}

pub fn validate_network_address(address: &str, expected_network: &str) -> bool {
    let trimmed = address.trim();
    let expected_prefix = address_prefix_for_network(expected_network);
    if !trimmed.starts_with(expected_prefix) {
        return false;
    }
    if trimmed.len() < 24 || trimmed.len() > 64 {
        return false;
    }
    trimmed[expected_prefix.len()..]
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub struct SessionVerifier;

impl SessionVerifier {
    pub fn verify_delegation_for_network(
        cert: &DelegationCertificate,
        current_height: u64,
        expected_network: &str,
    ) -> bool {
        if !cert.network_id.eq_ignore_ascii_case(expected_network.trim()) {
            return false;
        }
        Self::verify_delegation(cert, current_height)
    }

    pub fn verify_delegation(cert: &DelegationCertificate, current_height: u64) -> bool {
        if current_height > cert.expiration_height {
            return false;
        }
        let verifying_key = match VerifyingKey::from_sec1_bytes(&cert.enclave_root_pubkey) {
            Ok(vk) => vk,
            Err(_) => return false,
        };
        let signature = match Signature::from_der(&cert.enclave_signature) {
            Ok(sig) => sig,
            Err(_) => return false,
        };
        if let Some(pq_root) = cert.pq_hash_root {
            let net = cert.network_id.to_lowercase();
            let mut payload_v2 = Vec::new();
            payload_v2.extend_from_slice(format!("ProofCash_Delegation_v2:{}:", net).as_bytes());
            payload_v2.extend_from_slice(&cert.session_pubkey);
            payload_v2.extend_from_slice(&pq_root);
            payload_v2.extend_from_slice(&cert.expiration_height.to_le_bytes());
            if verifying_key.verify(&payload_v2, &signature).is_ok() {
                return true;
            }
        }
        let mut payload = Vec::new();
        payload.extend_from_slice(b"ProofCash_Delegation_v1");
        payload.extend_from_slice(&cert.session_pubkey);
        payload.extend_from_slice(&cert.expiration_height.to_le_bytes());
        verifying_key.verify(&payload, &signature).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};

    #[test]
    fn test_babyjubjub_signing() {
        let keypair = BabyJubjubKeypair::generate_deterministic(b"entropy_seed_123");
        let message = [0x42u8; 32];
        let sig = keypair.sign_message(&message);
        assert_ne!(sig, [0u8; 64]);
        assert!(verify_babyjubjub_schnorr(&keypair.public_point, &message, &sig));

        // Tampered message must fail Schnorr verification
        let mut bad_msg = message;
        bad_msg[0] ^= 1;
        assert!(!verify_babyjubjub_schnorr(&keypair.public_point, &bad_msg, &sig));

        // Tampered signature scalar must fail Schnorr verification
        let mut bad_sig = sig;
        bad_sig[35] ^= 1;
        assert!(!verify_babyjubjub_schnorr(&keypair.public_point, &message, &bad_sig));
    }

    #[test]
    fn test_p256_der_verification() {
        let sk = SigningKey::from_bytes((&[0x19u8; 32]).into()).unwrap();
        let vk_bytes: [u8; 33] = sk
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .try_into()
            .unwrap();
        let msg = b"treasury_proposal_digest";
        let sig: Signature = sk.sign(msg);
        assert!(verify_p256_der_compressed(&vk_bytes, msg, sig.to_der().as_bytes()));
        assert!(!verify_p256_der_compressed(&vk_bytes, b"tampered", sig.to_der().as_bytes()));
    }

    #[test]
    fn test_network_address_prefix_separation() {
        let mainnet_addr = "pc1q7k8m4v9w2x5n3p1r8t6y4a2c9e7g5abcdef";
        let testnet_addr = "tpc1q7k8m4v9w2x5n3p1r8t6y4a2c9e7g5abcde";
        assert!(validate_network_address(mainnet_addr, MAINNET_NETWORK_ID));
        assert!(!validate_network_address(mainnet_addr, TESTNET_NETWORK_ID));
        assert!(validate_network_address(testnet_addr, TESTNET_NETWORK_ID));
        assert!(!validate_network_address(testnet_addr, MAINNET_NETWORK_ID));
    }
}
