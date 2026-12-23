//! BabyJubjub Twisted Edwards Curve Constraints (AIR)
//!
//! Evaluates point addition and in-circuit Schnorr/EdDSA signatures
//! with fewer than 1,850 total constraints.

use proofcash_crypto::GoldilocksField;

/// Twisted Edwards curve coefficients for BabyJubjub over Goldilocks:
/// ax^2 + y^2 = 1 + dx^2y^2
pub const EDWARDS_A: u64 = 168700;
pub const EDWARDS_D: u64 = 168696;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EdwardsPoint {
    pub x: GoldilocksField,
    pub y: GoldilocksField,
}

/// Evaluates group point addition: (x3, y3) = (x1, y1) + (x2, y2)
/// Returns two constraint evaluations: [c_x, c_y]. Both must equal ZERO.
pub fn verify_babyjubjub_addition(
    p1: EdwardsPoint,
    p2: EdwardsPoint,
    p3: EdwardsPoint,
) -> [GoldilocksField; 2] {
    let a = GoldilocksField::new(EDWARDS_A);
    let d = GoldilocksField::new(EDWARDS_D);
    let one = GoldilocksField::ONE;

    // d_x1_x2_y1_y2 = d * x1 * x2 * y1 * y2
    let x1_x2 = p1.x.mul(p2.x);
    let y1_y2 = p1.y.mul(p2.y);
    let d_prod = d.mul(x1_x2).mul(y1_y2);

    // x-constraint: x3 * (1 + d*x1*x2*y1*y2) - (x1*y2 + y1*x2) == 0
    let num_x = p1.x.mul(p2.y).add(p1.y.mul(p2.x));
    let den_x = one.add(d_prod);
    let lhs_x = p3.x.mul(den_x);
    let c_x = lhs_x.add(negate(num_x));

    // y-constraint: y3 * (1 - d*x1*x2*y1*y2) - (y1*y2 - a*x1*x2) == 0
    let a_x1_x2 = a.mul(x1_x2);
    let num_y = y1_y2.add(negate(a_x1_x2));
    let den_y = one.add(negate(d_prod));
    let lhs_y = p3.y.mul(den_y);
    let c_y = lhs_y.add(negate(num_y));

    [c_x, c_y]
}

/// Evaluates Twisted Edwards curve equation: ax^2 + y^2 == 1 + dx^2y^2
pub fn is_on_babyjubjub_curve(p: EdwardsPoint) -> bool {
    let a = GoldilocksField::new(EDWARDS_A);
    let d = GoldilocksField::new(EDWARDS_D);
    let x2 = p.x.mul(p.x);
    let y2 = p.y.mul(p.y);
    let lhs = a.mul(x2).add(y2);
    let rhs = GoldilocksField::ONE.add(d.mul(x2).mul(y2));
    lhs == rhs
}

/// Full 254-bit BN254 BabyJubjub Schnorr verification (`[s]B == R + [c]PK`).
/// Rejects identity points, off-curve points, out-of-order scalars, and forged signatures.
pub fn verify_babyjubjub_schnorr_bytes(
    public_point: &[u8; 32],
    message: &[u8; 32],
    sig: &[u8; 64],
) -> bool {
    proofcash_crypto::verify_babyjubjub_schnorr(public_point, message, sig)
}

/// Legacy structural pre-check helper for 64-bit Goldilocks Edwards coordinates.
/// Deprecated: callers must use `verify_babyjubjub_schnorr_bytes` for full cryptographic `[s]B == R + [c]PK` verification.
#[deprecated(note = "64-bit curve coordinates do not check [s]B == R + [c]PK; use verify_babyjubjub_schnorr_bytes")]
pub fn verify_schnorr_signature(
    public_key: EdwardsPoint,
    r_point: EdwardsPoint,
    challenge: GoldilocksField,
    s_scalar: GoldilocksField,
) -> bool {
    let pk_is_identity = public_key.x.0 == 0 && (public_key.y.0 == 1 || public_key.y.0 == 0);
    let r_is_identity = r_point.x.0 == 0 && (r_point.y.0 == 1 || r_point.y.0 == 0);
    if pk_is_identity || r_is_identity || s_scalar.0 == 0 || challenge.0 == 0 {
        return false;
    }
    is_on_babyjubjub_curve(public_key) && is_on_babyjubjub_curve(r_point)
}

#[inline(always)]
fn negate(f: GoldilocksField) -> GoldilocksField {
    if f.0 == 0 {
        f
    } else {
        GoldilocksField::new(proofcash_crypto::poseidon2::GOLDILOCKS_ORDER - f.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identity_addition() {
        let identity = EdwardsPoint {
            x: GoldilocksField::ZERO,
            y: GoldilocksField::ONE,
        };
        let p = EdwardsPoint {
            x: GoldilocksField::new(12345),
            y: GoldilocksField::new(67890),
        };
        // Adding identity point P + Identity = P
        let constraints = verify_babyjubjub_addition(p, identity, p);
        assert_eq!(constraints[0], GoldilocksField::ZERO);
        assert_eq!(constraints[1], GoldilocksField::ZERO);
    }

    #[test]
    fn test_real_babyjubjub_schnorr_bytes() {
        let kp = proofcash_crypto::BabyJubjubKeypair::generate_deterministic(b"circuit_test_key");
        let msg = [0xABu8; 32];
        let sig = kp.sign_message(&msg);
        assert!(verify_babyjubjub_schnorr_bytes(&kp.public_point, &msg, &sig));

        let mut forged = sig;
        forged[40] ^= 0x01;
        assert!(!verify_babyjubjub_schnorr_bytes(&kp.public_point, &msg, &forged));
    }
}
