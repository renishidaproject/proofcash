//! ProofCash Institutional Real-World Asset (RWA) eUTXO Engine
//!
//! Enables native tokenization and per-second yield streaming for institutional
//! assets (US Treasury Bills, Intraday Repo, Municipal Energy Bonds) without
//! smart-contract reentrancy vulnerabilities.
//! Hardened with Lifecycle Status FSM (Frozen/Defaulted circuit breakers) and Yield Modes.
//! Author: Ren Ishida (October 2026)

use crate::output::PicoJoules;
use proofcash_crypto::blake3_digest;
use serde::{Deserialize, Serialize};

const SECONDS_PER_YEAR: u128 = 31_557_600; // 365.25 days in seconds

/// Operational lifecycle state of an institutional RWA asset
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RwaLifecycleStatus {
    /// Normal operation: continuous yield accrual active
    Active,
    /// Regulatory or compliance freeze: yield accrual suspended
    Frozen,
    /// Early redemption or bond call exercised by issuer
    CalledEarly,
    /// Issuer insolvency or sovereign default: yield wiped, principal frozen
    Defaulted,
    /// Reached maturity timestamp: principal redeemable, yield stopped
    Matured,
}

/// Coupon compounding and distribution schedule
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum YieldMode {
    /// Continuous linear streaming yield (Standard for T-Bills, Commercial Paper, Overnight Repo)
    ContinuousLinear,
    /// Discrete semi-annual coupon distributions (Standard for 2Y, 5Y, 10Y, 30Y Treasury Notes)
    SemiAnnualCoupon,
}

/// Descriptor metadata for an institutional tokenized Real-World Asset (RWA)
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RwaAssetDescriptor {
    pub asset_id: [u8; 32],
    /// Canonical international identifier (ISIN or CUSIP)
    pub isin_cusip: String,
    pub issuer_name: String,
    /// Hardware attestation public key of the regulated issuing entity
    #[serde(with = "crate::serde_pubkey33")]
    pub issuer_attestation_pk: [u8; 33],
    /// Face par value in exact pico-Joules (1 PCASH = 10^12 pJ)
    pub face_value_pj: PicoJoules,
    /// Annualized coupon yield in basis points (e.g. 485 bps = 4.85% APY)
    pub annual_yield_bps: u32,
    pub yield_mode: YieldMode,
    pub lifecycle_status: RwaLifecycleStatus,
    /// Timestamp at which the current lifecycle status became effective
    pub status_effective_timestamp: u64,
    pub issuance_timestamp: u64,
    pub maturity_timestamp: u64,
}

impl RwaAssetDescriptor {
    /// Creates a new authenticated institutional RWA asset descriptor
    pub fn new(
        isin_cusip: &str,
        issuer_name: &str,
        issuer_pk: [u8; 33],
        face_value_pj: PicoJoules,
        annual_yield_bps: u32,
        yield_mode: YieldMode,
        issuance_timestamp: u64,
        maturity_timestamp: u64,
    ) -> Self {
        let mut raw = Vec::new();
        raw.extend_from_slice(isin_cusip.as_bytes());
        raw.extend_from_slice(issuer_name.as_bytes());
        raw.extend_from_slice(&face_value_pj.to_be_bytes());
        raw.extend_from_slice(&annual_yield_bps.to_be_bytes());
        let asset_id = blake3_digest(&raw);

        Self {
            asset_id,
            isin_cusip: isin_cusip.to_string(),
            issuer_name: issuer_name.to_string(),
            issuer_attestation_pk: issuer_pk,
            face_value_pj,
            annual_yield_bps,
            yield_mode,
            lifecycle_status: RwaLifecycleStatus::Active,
            status_effective_timestamp: issuance_timestamp,
            issuance_timestamp,
            maturity_timestamp,
        }
    }

    /// Updates the lifecycle status of the asset (e.g. emergency compliance freeze or default)
    pub fn update_lifecycle_status(&mut self, new_status: RwaLifecycleStatus, effective_timestamp: u64) {
        self.lifecycle_status = new_status;
        self.status_effective_timestamp = effective_timestamp;
    }

    /// Calculates continuous streaming yield earned between two timestamps with exact integer precision
    pub fn calculate_accrued_yield_pj(&self, from_timestamp: u64, to_timestamp: u64) -> PicoJoules {
        if to_timestamp <= from_timestamp {
            return 0;
        }

        // Circuit breaker: Defaulted assets yield zero
        if self.lifecycle_status == RwaLifecycleStatus::Defaulted {
            return 0;
        }

        // Cap accrual at status freeze, early call, or bond maturity
        let mut effective_end = to_timestamp.min(self.maturity_timestamp);
        if self.lifecycle_status == RwaLifecycleStatus::Frozen || self.lifecycle_status == RwaLifecycleStatus::CalledEarly {
            effective_end = effective_end.min(self.status_effective_timestamp);
        }

        if effective_end <= from_timestamp {
            return 0;
        }

        let elapsed_seconds = (effective_end - from_timestamp) as u128;
        let face_val = self.face_value_pj;
        let bps = self.annual_yield_bps as u128;

        // Linear continuous streaming formula: (FaceValue * bps * elapsed_seconds) / (10,000 * SECONDS_PER_YEAR)
        let numerator = face_val.saturating_mul(bps).saturating_mul(elapsed_seconds);
        let denominator = 10_000u128 * SECONDS_PER_YEAR;

        numerator / denominator
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rwa_treasury_yield_and_circuit_breaker() {
        let one_pcash_pj = 1_000_000_000_000u128;
        // $10,000,000 PCASH 6-Month US Treasury @ 5.00% APY (500 bps)
        let mut bond = RwaAssetDescriptor::new(
            "US912828ZG91",
            "BlackRock_BUIDL_Treasury_Vault",
            [1u8; 33],
            10_000_000 * one_pcash_pj,
            500, // 5.00%
            YieldMode::ContinuousLinear,
            1798729200,
            1798729200 + 15_778_800, // 6 months in seconds
        );

        // 6 months yield is $250,000 PCASH
        let half_year_yield = bond.calculate_accrued_yield_pj(1798729200, 1798729200 + 15_778_800);
        let expected_half_year = 250_000 * one_pcash_pj;
        let diff = (half_year_yield as i128 - expected_half_year as i128).abs();
        assert!(diff < (one_pcash_pj as i128));

        // Test Freeze Circuit Breaker: Frozen after 3 months
        let three_months = 1798729200 + (15_778_800 / 2);
        bond.update_lifecycle_status(RwaLifecycleStatus::Frozen, three_months);

        // Asking for 6 months yield when frozen at 3 months must only yield 3 months ($125,000 PCASH)
        let frozen_yield = bond.calculate_accrued_yield_pj(1798729200, 1798729200 + 15_778_800);
        let expected_frozen = 125_000 * one_pcash_pj;
        let frozen_diff = (frozen_yield as i128 - expected_frozen as i128).abs();
        assert!(frozen_diff < (one_pcash_pj as i128));

        // Test Default Circuit Breaker: Defaulted bond yields zero
        bond.update_lifecycle_status(RwaLifecycleStatus::Defaulted, three_months);
        assert_eq!(bond.calculate_accrued_yield_pj(1798729200, 1798729200 + 15_778_800), 0);
    }
}
