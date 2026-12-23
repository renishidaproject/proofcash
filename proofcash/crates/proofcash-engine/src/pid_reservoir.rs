//! PID-Damped Thermodynamic Fee Reservoir Controller
//!
//! Regulates block payout yield to maintain baseline thermodynamic security
//! without inflating supply beyond the 1,000,000,000 PCASH cap.
//! Uses deterministic fixed-point integer arithmetic (1e9 scale) with zero `f64`
//! non-determinism across platforms, plus Anti-Windup Clamping and Leaky Integration.

use proofcash_core::output::PicoJoules;

/// Fixed-point unit scale: `1_000_000_000` represents `1.0`.
pub const PID_RESERVOIR_SCALE: i128 = 1_000_000_000;

#[derive(Clone, Debug)]
pub struct ReservoirConfig {
    pub kp_scaled: i128,
    pub ki_scaled: i128,
    pub kd_scaled: i128,
    /// Leaky integration forgetting factor in `1e9` fixed-point (e.g., 0.98 = 980_000_000)
    pub alpha_scaled: i128,
    /// Maximum payout ceiling multiplier in `1e9` fixed-point (e.g., 1.5 = 1_500_000_000)
    pub max_payout_multiplier_scaled: i128,
}

impl Default for ReservoirConfig {
    fn default() -> Self {
        Self {
            kp_scaled: 500_000_000,                  // 0.5
            ki_scaled: 50_000_000,                   // 0.05
            kd_scaled: 100_000_000,                  // 0.1
            alpha_scaled: 980_000_000,               // 0.98
            max_payout_multiplier_scaled: 1_500_000_000, // 1.5
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct PidFeeReservoir {
    /// Total balance held in the reservoir (in Pico-Joules)
    pub balance: PicoJoules,
    /// Total fees burned permanently by protocol velocity (in Pico-Joules)
    pub total_burned: PicoJoules,
    /// Leaky integral state (`1e9` fixed-point)
    pub integral_state_scaled: i128,
    /// Previous error for derivative calculation (`1e9` fixed-point)
    pub prev_error_scaled: i128,
    /// Configuration constants
    pub config: ReservoirConfig,
}

impl PidFeeReservoir {
    pub fn new(config: ReservoirConfig) -> Self {
        Self {
            balance: 0,
            total_burned: 0,
            integral_state_scaled: 0,
            prev_error_scaled: 0,
            config,
        }
    }

    /// Deposits a public transaction fee: 50% permanently burned, 50% added to reservoir
    pub fn deposit_fee(&mut self, fee: PicoJoules) {
        let burn_amount = fee / 2;
        let reservoir_amount = fee - burn_amount;
        self.total_burned = self.total_burned.saturating_add(burn_amount);
        self.balance = self.balance.saturating_add(reservoir_amount);
    }

    /// Deterministically computes the smoothed payout emitted to block provers/miners
    /// using pure integer fixed-point arithmetic.
    pub fn calculate_and_emit_payout(
        &mut self,
        current_difficulty: u128,
        target_difficulty: u128,
        base_block_subsidy: PicoJoules,
    ) -> PicoJoules {
        if self.balance == 0 || target_difficulty == 0 {
            return 0;
        }

        // Error in [-1e9, 1e9] fixed point (positive if difficulty dropped below target)
        let target_i = target_difficulty.min(i128::MAX as u128) as i128;
        let current_i = current_difficulty.min(i128::MAX as u128) as i128;
        let error_scaled = (((target_i - current_i).clamp(-target_i, target_i)) * PID_RESERVOIR_SCALE) / target_i;

        // Leaky integration with anti-windup clamp [-10.0, 10.0]
        let decayed = (self.config.alpha_scaled * self.integral_state_scaled) / PID_RESERVOIR_SCALE;
        self.integral_state_scaled = (decayed + error_scaled)
            .clamp(-10 * PID_RESERVOIR_SCALE, 10 * PID_RESERVOIR_SCALE);

        // Derivative term
        let derivative_scaled = error_scaled - self.prev_error_scaled;
        self.prev_error_scaled = error_scaled;

        // PID signal
        let pid_signal_scaled = ((self.config.kp_scaled * error_scaled)
            + (self.config.ki_scaled * self.integral_state_scaled)
            + (self.config.kd_scaled * derivative_scaled))
            / PID_RESERVOIR_SCALE;

        let target_multiplier_scaled = (PID_RESERVOIR_SCALE + pid_signal_scaled)
            .clamp(0, self.config.max_payout_multiplier_scaled) as u128;

        // Base smooth emission: 1/100,000th of reservoir per block * multiplier
        let nominal_payout = ((self.balance / 100_000).saturating_mul(target_multiplier_scaled))
            / (PID_RESERVOIR_SCALE as u128);
        let max_allowed = (base_block_subsidy.saturating_mul(self.config.max_payout_multiplier_scaled as u128))
            / (PID_RESERVOIR_SCALE as u128);

        let final_payout = nominal_payout.min(max_allowed).min(self.balance);
        self.balance -= final_payout;
        final_payout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fee_split_and_burn() {
        let mut reservoir = PidFeeReservoir::default();
        reservoir.deposit_fee(1000);
        assert_eq!(reservoir.total_burned, 500);
        assert_eq!(reservoir.balance, 500);
    }

    #[test]
    fn test_pid_anti_windup_clamp() {
        let mut reservoir = PidFeeReservoir::default();
        reservoir.balance = 1_000_000_000_000; // 1 PCASH
        let base_subsidy = 100_000_000_000; // 0.1 PCASH

        // Massive difficulty collapse: error = +1.0
        let payout = reservoir.calculate_and_emit_payout(0, 100, base_subsidy);
        let max_allowed = (base_subsidy * 3) / 2;
        assert!(payout <= max_allowed);
        assert!(payout > 0);
    }
}
