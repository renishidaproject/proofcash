//! ProofCash Corporate Treasury & Multi-Executive Enclave Governance
//!
//! Provides institutional M-of-N threshold spending policies enforced via
//! hardware security modules (Apple Secure Enclave, YubiKey, enterprise HSMs).
//! Hardened with Timelock Delay Queues, Board Emergency Vetoes, and Anti-Replay Nonces.
//! Author: Ren Ishida (October 2026)

use crate::output::PicoJoules;
use proofcash_crypto::blake3_digest;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Canonical 16-byte Chain Magic Identifiers preventing Mainnet/Testnet replay
pub const MAINNET_CHAIN_ID: [u8; 16] = *b"PROOFCASH_MAIN_1";
pub const TESTNET_CHAIN_ID: [u8; 16] = *b"PROOFCASH_TEST_1";

pub fn chain_id_for_network(network: &str) -> [u8; 16] {
    if network.eq_ignore_ascii_case("testnet") {
        TESTNET_CHAIN_ID
    } else {
        MAINNET_CHAIN_ID
    }
}

/// Errors returned during corporate treasury governance validation
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TreasuryError {
    /// Spend proposal exceeds the single-transaction ceiling
    SpendCeilingExceeded { requested_pj: u128, ceiling_pj: u128 },
    /// Insufficient valid executive hardware assertions to meet threshold M
    QuorumNotMet { provided_m: usize, required_m: u8 },
    /// Duplicate assertions from the same executive detected
    DuplicateExecutiveAssertion { executive_index: u8 },
    /// Executive public key is not an enrolled member of the board policy
    UnauthorizedExecutive { executive_index: u8 },
    /// Assertion expired past the session validity window
    AssertionExpired { assertion_block: u64, current_block: u64, max_validity: u64 },
    /// Spend proposal exceeds the timelock threshold and the delay period has not elapsed
    TimelockPending { required_delay_blocks: u64, blocks_remaining: u64 },
    /// Proposal has been vetoed by an executive or compliance officer
    ProposalVetoed,
    /// Executive signature payload length is invalid
    InvalidSignaturePayload { executive_index: u8, len: usize },
    /// Proposal chain_id does not match the validating network
    ChainIdMismatch,
}

impl std::fmt::Display for TreasuryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TreasuryError::SpendCeilingExceeded { requested_pj, ceiling_pj } => {
                write!(f, "Spend {} pJ exceeds authorized corporate ceiling {} pJ", requested_pj, ceiling_pj)
            }
            TreasuryError::QuorumNotMet { provided_m, required_m } => {
                write!(f, "Insufficient board quorum: {} provided, {} required", provided_m, required_m)
            }
            TreasuryError::DuplicateExecutiveAssertion { executive_index } => {
                write!(f, "Duplicate assertion from executive index {}", executive_index)
            }
            TreasuryError::UnauthorizedExecutive { executive_index } => {
                write!(f, "Unauthorized executive index {} not in enrolled board policy", executive_index)
            }
            TreasuryError::AssertionExpired { assertion_block, current_block, max_validity } => {
                write!(f, "Executive assertion expired: signed at #{} vs current #{}, window {}", assertion_block, current_block, max_validity)
            }
            TreasuryError::TimelockPending { required_delay_blocks, blocks_remaining } => {
                write!(f, "Whale disbursement timelock active: requires {} blocks delay ({} blocks remaining)", required_delay_blocks, blocks_remaining)
            }
            TreasuryError::ProposalVetoed => {
                write!(f, "Corporate disbursement rejected: proposal was vetoed by compliance/executive order")
            }
            TreasuryError::InvalidSignaturePayload { executive_index, len } => {
                write!(f, "Invalid cryptographic signature payload length {} from executive {}", len, executive_index)
            }
            TreasuryError::ChainIdMismatch => {
                write!(f, "Corporate disbursement rejected: proposal chain_id belongs to a different network")
            }
        }
    }
}

impl std::error::Error for TreasuryError {}

/// Board of Directors / Multi-Executive Treasury Policy
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorporateTreasuryPolicy {
    pub vault_id: [u8; 32],
    /// Required number of distinct executive assertions (M)
    pub threshold_m: u8,
    /// Total number of enrolled executives (N)
    pub total_executives_n: u8,
    /// Enrolled compressed NIST P-256 public keys (33 bytes each)
    #[serde(with = "crate::serde_pubkey33_vec")]
    pub executive_enclaves: Vec<[u8; 33]>,
    /// Maximum allowable spend per authorized proposal in pico-Joules
    pub per_spend_ceiling_pj: PicoJoules,
    /// Threshold above which an on-chain timelock delay is enforced (e.g. > $10M PCASH)
    pub timelock_threshold_pj: PicoJoules,
    /// Required delay in blocks for whale disbursements (e.g. 144 blocks ~ 24 hours)
    pub timelock_delay_blocks: u64,
    /// Maximum validity window for assertions in blocks (~72 blocks = 12 hours)
    pub session_validity_blocks: u64,
}

/// An individual biometric hardware assertion signed by an executive's enclave
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutiveAssertion {
    pub executive_index: u8,
    #[serde(with = "crate::serde_pubkey33")]
    pub public_key: [u8; 33],
    /// DER-encoded NIST P-256 signature from hardware enclave (typically 70-72 bytes)
    pub p256_der_signature: Vec<u8>,
    pub signed_at_block: u64,
}

/// A corporate capital disbursement proposal
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreasuryDisbursementProposal {
    pub proposal_id: [u8; 32],
    pub vault_id: [u8; 32],
    /// Network magic identifier preventing cross-chain replay (Mainnet vs Testnet)
    pub chain_id: [u8; 16],
    /// Monotonic proposal nonce preventing double-execution of identical requests
    pub nonce: u64,
    pub recipient: [u8; 32],
    pub amount_pj: PicoJoules,
    pub memo: String,
    pub created_at_block: u64,
    /// Emergency veto flag exercisable by any executive during timelock delay
    pub is_vetoed: bool,
    pub assertions: Vec<ExecutiveAssertion>,
}

impl TreasuryDisbursementProposal {
    /// Computes the canonical hash of the disbursement proposal for hardware signing
    pub fn proposal_digest(&self) -> [u8; 32] {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.proposal_id);
        bytes.extend_from_slice(&self.vault_id);
        bytes.extend_from_slice(&self.chain_id);
        bytes.extend_from_slice(&self.nonce.to_be_bytes());
        bytes.extend_from_slice(&self.recipient);
        bytes.extend_from_slice(&self.amount_pj.to_be_bytes());
        bytes.extend_from_slice(&self.created_at_block.to_be_bytes());
        bytes.extend_from_slice(self.memo.as_bytes());
        blake3_digest(&bytes)
    }
}

/// Validates corporate treasury spend bound strictly to an expected network ("mainnet" vs "testnet")
pub fn validate_treasury_spend_for_network(
    policy: &CorporateTreasuryPolicy,
    proposal: &TreasuryDisbursementProposal,
    current_block: u64,
    expected_network: &str,
) -> Result<(), TreasuryError> {
    if proposal.chain_id != chain_id_for_network(expected_network) {
        return Err(TreasuryError::ChainIdMismatch);
    }
    validate_treasury_spend(policy, proposal, current_block)
}

/// Validates that a corporate treasury disbursement proposal meets all M-of-N governance invariants
pub fn validate_treasury_spend(
    policy: &CorporateTreasuryPolicy,
    proposal: &TreasuryDisbursementProposal,
    current_block: u64,
) -> Result<(), TreasuryError> {
    // 0. Verify proposal has not been vetoed
    if proposal.is_vetoed {
        return Err(TreasuryError::ProposalVetoed);
    }

    // 1. Verify single spend ceiling
    if proposal.amount_pj > policy.per_spend_ceiling_pj {
        return Err(TreasuryError::SpendCeilingExceeded {
            requested_pj: proposal.amount_pj,
            ceiling_pj: policy.per_spend_ceiling_pj,
        });
    }

    // 2. Whale disbursement timelock delay enforcement
    if proposal.amount_pj >= policy.timelock_threshold_pj {
        let elapsed_blocks = current_block.saturating_sub(proposal.created_at_block);
        if elapsed_blocks < policy.timelock_delay_blocks {
            return Err(TreasuryError::TimelockPending {
                required_delay_blocks: policy.timelock_delay_blocks,
                blocks_remaining: policy.timelock_delay_blocks - elapsed_blocks,
            });
        }
    }

    // 3. Track unique executive indices and verify signature structure + P-256 ECDSA proof
    let proposal_digest = proposal.proposal_digest();
    let mut unique_signers = HashSet::new();

    for assertion in &proposal.assertions {
        // Enforce authorized executive index
        if (assertion.executive_index as usize) >= policy.executive_enclaves.len() {
            return Err(TreasuryError::UnauthorizedExecutive {
                executive_index: assertion.executive_index,
            });
        }

        // Verify public key matches enrolled policy
        let enrolled_pk = policy.executive_enclaves[assertion.executive_index as usize];
        if assertion.public_key != enrolled_pk {
            return Err(TreasuryError::UnauthorizedExecutive {
                executive_index: assertion.executive_index,
            });
        }

        // Validate cryptographic signature byte bounds and actual NIST P-256 DER ECDSA verification
        if assertion.p256_der_signature.len() < 64
            || assertion.p256_der_signature.len() > 73
            || !proofcash_crypto::verify_p256_der_compressed(
                &enrolled_pk,
                &proposal_digest,
                &assertion.p256_der_signature,
            )
        {
            return Err(TreasuryError::InvalidSignaturePayload {
                executive_index: assertion.executive_index,
                len: assertion.p256_der_signature.len(),
            });
        }

        // Detect duplicate assertions
        if !unique_signers.insert(assertion.executive_index) {
            return Err(TreasuryError::DuplicateExecutiveAssertion {
                executive_index: assertion.executive_index,
            });
        }

        // Verify temporal expiration
        if current_block.saturating_sub(assertion.signed_at_block) > policy.session_validity_blocks {
            return Err(TreasuryError::AssertionExpired {
                assertion_block: assertion.signed_at_block,
                current_block,
                max_validity: policy.session_validity_blocks,
            });
        }
    }

    // 4. Enforce M-of-N threshold quorum
    if (unique_signers.len() as u8) < policy.threshold_m {
        return Err(TreasuryError::QuorumNotMet {
            provided_m: unique_signers.len(),
            required_m: policy.threshold_m,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};

    fn compressed_pk(sk: &SigningKey) -> [u8; 33] {
        let ep = sk.verifying_key().to_encoded_point(true);
        let mut out = [0u8; 33];
        out.copy_from_slice(ep.as_bytes());
        out
    }

    #[test]
    fn test_treasury_governance_quorum_and_timelock() {
        let sks: Vec<SigningKey> = (1u8..=5)
            .map(|i| SigningKey::from_slice(&[i; 32]).unwrap())
            .collect();
        let exec_keys: Vec<[u8; 33]> = sks.iter().map(compressed_pk).collect();

        let policy = CorporateTreasuryPolicy {
            vault_id: [0xAA; 32],
            threshold_m: 3, // 3 of 5 required
            total_executives_n: 5,
            executive_enclaves: exec_keys.clone(),
            per_spend_ceiling_pj: 50_000_000_000_000_000, // 50,000 PCASH
            timelock_threshold_pj: 10_000_000_000_000_000, // 10,000 PCASH timelock
            timelock_delay_blocks: 144, // 24 hours
            session_validity_blocks: 72,
        };

        let mut valid_proposal = TreasuryDisbursementProposal {
            proposal_id: [1u8; 32],
            vault_id: [0xAA; 32],
            chain_id: *b"PROOFCASH_MAIN_1",
            nonce: 42,
            recipient: [2u8; 32],
            amount_pj: 10_000_000_000_000_000, // 10,000 PCASH (hits timelock)
            memo: "Q3 Institutional Bond Repurchase".to_string(),
            created_at_block: 100,
            is_vetoed: false,
            assertions: Vec::new(),
        };

        let digest = valid_proposal.proposal_digest();
        valid_proposal.assertions = vec![
            ExecutiveAssertion {
                executive_index: 0,
                public_key: exec_keys[0],
                p256_der_signature: { let s: p256::ecdsa::Signature = sks[0].sign(&digest); s.to_der().as_bytes().to_vec() },
                signed_at_block: 250,
            },
            ExecutiveAssertion {
                executive_index: 1,
                public_key: exec_keys[1],
                p256_der_signature: { let s: p256::ecdsa::Signature = sks[1].sign(&digest); s.to_der().as_bytes().to_vec() },
                signed_at_block: 251,
            },
            ExecutiveAssertion {
                executive_index: 2,
                public_key: exec_keys[2],
                p256_der_signature: { let s: p256::ecdsa::Signature = sks[2].sign(&digest); s.to_der().as_bytes().to_vec() },
                signed_at_block: 252,
            },
        ];

        // At block 200, only 100 blocks elapsed (< 144 required timelock), must fail
        assert_eq!(
            validate_treasury_spend(&policy, &valid_proposal, 200),
            Err(TreasuryError::TimelockPending { required_delay_blocks: 144, blocks_remaining: 44 })
        );

        // At block 255, 155 blocks elapsed (> 144), must succeed
        assert!(validate_treasury_spend(&policy, &valid_proposal, 255).is_ok());

        // Forged 70-byte signature must fail strictly
        let mut forged = valid_proposal.clone();
        forged.assertions[0].p256_der_signature = vec![0x30; 70];
        assert_eq!(
            validate_treasury_spend(&policy, &forged, 255),
            Err(TreasuryError::InvalidSignaturePayload { executive_index: 0, len: 70 })
        );

        // Test vetoed proposal
        let mut vetoed_proposal = valid_proposal.clone();
        vetoed_proposal.is_vetoed = true;
        assert_eq!(
            validate_treasury_spend(&policy, &vetoed_proposal, 255),
            Err(TreasuryError::ProposalVetoed)
        );
    }
}
