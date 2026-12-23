//! 64-bit and 128-bit Range Check Gadget (AIR)
//!
//! Decomposes integer values into 16-bit limbs to prove non-negativity
//! and prevent field underflow/overflow balance exploits.

use proofcash_crypto::poseidon2::GOLDILOCKS_ORDER;
use proofcash_crypto::GoldilocksField;

#[derive(Clone, Copy, Debug, Default)]
pub struct RangeCheckLimb {
    pub limb: GoldilocksField,
}

/// Verifies that value v decomposes strictly into four 16-bit limbs:
/// `v = L0 + L1 * 2^16 + L2 * 2^32 + L3 * 2^48`
/// enforcing `0 <= L_i < 65536` for every limb AND `recon < GOLDILOCKS_ORDER` (non-wrapping).
pub fn verify_range_64(
    v: GoldilocksField,
    limbs: &[GoldilocksField; 4],
) -> GoldilocksField {
    // Reject any limb >= 2^16 (prevents field wraparound / fake limb substitution)
    if limbs.iter().any(|l| l.0 >= (1u64 << 16)) {
        return GoldilocksField::ONE;
    }

    let recon_u128 = (limbs[0].0 as u128)
        | ((limbs[1].0 as u128) << 16)
        | ((limbs[2].0 as u128) << 32)
        | ((limbs[3].0 as u128) << 48);

    // Reject reconstructed 64-bit integer if it wraps modulo GOLDILOCKS_ORDER
    if recon_u128 >= GOLDILOCKS_ORDER as u128 {
        return GoldilocksField::ONE;
    }

    let reconstructed = GoldilocksField::new(recon_u128 as u64);
    let neg_reconstructed = if reconstructed.0 == 0 {
        reconstructed
    } else {
        GoldilocksField::new(GOLDILOCKS_ORDER - reconstructed.0)
    };

    v.add(neg_reconstructed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_range_check() {
        let val = 0x1234_5678_9ABC_DEF0u64;
        let l0 = GoldilocksField::new((val & 0xFFFF) as u64);
        let l1 = GoldilocksField::new(((val >> 16) & 0xFFFF) as u64);
        let l2 = GoldilocksField::new(((val >> 32) & 0xFFFF) as u64);
        let l3 = GoldilocksField::new(((val >> 48) & 0xFFFF) as u64);

        let v = GoldilocksField::new(val);
        let diff = verify_range_64(v, &[l0, l1, l2, l3]);
        assert_eq!(diff, GoldilocksField::ZERO);
    }

    #[test]
    fn test_out_of_range_limb_and_wrap_rejected() {
        // Limb L0 = 70_000 (>= 65536) must fail even if arithmetic sum matches!
        let v = GoldilocksField::new(70_000);
        let diff = verify_range_64(
            v,
            &[
                GoldilocksField::new(70_000),
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
            ],
        );
        assert_ne!(diff, GoldilocksField::ZERO);

        // Wraparound value >= GOLDILOCKS_ORDER (0xFFFF_FFFF_0000_0001) must fail!
        let wrap = GOLDILOCKS_ORDER + 5;
        let w_limbs = [
            GoldilocksField::new((wrap & 0xFFFF) as u64),
            GoldilocksField::new(((wrap >> 16) & 0xFFFF) as u64),
            GoldilocksField::new(((wrap >> 32) & 0xFFFF) as u64),
            GoldilocksField::new(((wrap >> 48) & 0xFFFF) as u64),
        ];
        assert_ne!(verify_range_64(GoldilocksField::new(wrap), &w_limbs), GoldilocksField::ZERO);
    }
}
