//! Layer-1 Unidirectional Payment Channels (BabyJubjub Schnorr)
//!
//! Enables trust-minimized, high-frequency autonomous AI-agent streaming settlements
//! anchored directly on ProofCash Layer-1:
//! - Signatures: compressed 32-byte BabyJubjub points & 64-byte Schnorr signatures
//!   (`[s]B == R + [c]PK`), matching Tier 2 ZK-native delegation.
//! - Unidirectional cumulative vouchers: the payer signs strictly increasing `(seq, cumulative_amount_pj)`
//!   totals so a server stores only the single latest signature and the payer never needs a watchtower.
//! - Cooperative close settles immediately in 1 block with zero dispute wait.
//! - Unilateral force-close enforces `dispute_window_blocks` (default 144 blocks ~ 24h at 600s/block;
//!   hard consensus minimum `MAX_REORG_DEPTH = 32` blocks ~ 5.3h).
//! - Expired abandoned `Open` channels can be finalized at/after `expiry_height` for a 100% payer refund.

use crate::output::PicoJoules;
use crate::reorg::MAX_REORG_DEPTH;
use crate::treasury::chain_id_for_network;
use proofcash_crypto::{blake3_digest, verify_babyjubjub_schnorr};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Default unilateral force-close dispute window: 144 blocks (~24 hours at 600s/block).
pub const DEFAULT_CHANNEL_DISPUTE_BLOCKS: u64 = 144;

/// Hard consensus minimum dispute window: must equal/exceed `MAX_REORG_DEPTH` (32 blocks ~ 5.3h).
pub const MIN_CHANNEL_DISPUTE_BLOCKS: u64 = MAX_REORG_DEPTH;

mod sig64_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        bytes.as_slice().serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = <Vec<u8>>::deserialize(deserializer)?;
        if v.len() == 64 {
            let mut arr = [0u8; 64];
            arr.copy_from_slice(&v);
            Ok(arr)
        } else {
            Err(serde::de::Error::invalid_length(v.len(), &"exactly 64 bytes"))
        }
    }
}

/// Opens a new unidirectional L1 payment channel funded by `payer_pubkey`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelOpen {
    pub channel_id: [u8; 32],
    pub chain_id: [u8; 16],
    pub payer_pubkey: [u8; 32],
    pub payee_pubkey: [u8; 32],
    pub deposit_pj: PicoJoules,
    pub dispute_window_blocks: u64,
    pub expiry_height: u64,
    #[serde(with = "sig64_serde")]
    pub payer_signature: [u8; 64],
}

impl ChannelOpen {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(160);
        buf.extend_from_slice(b"ProofCash_ChanOpen_v1");
        buf.extend_from_slice(&self.channel_id);
        buf.extend_from_slice(&self.chain_id);
        buf.extend_from_slice(&self.payer_pubkey);
        buf.extend_from_slice(&self.payee_pubkey);
        buf.extend_from_slice(&self.deposit_pj.to_le_bytes());
        buf.extend_from_slice(&self.dispute_window_blocks.to_le_bytes());
        buf.extend_from_slice(&self.expiry_height.to_le_bytes());
        blake3_digest(&buf)
    }
}

/// Off-chain cumulative micropayment voucher signed by the payer's BabyJubjub key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelVoucher {
    pub channel_id: [u8; 32],
    pub chain_id: [u8; 16],
    pub cumulative_amount_pj: PicoJoules,
    pub seq: u64,
    #[serde(with = "sig64_serde")]
    pub payer_signature: [u8; 64],
}

impl ChannelVoucher {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(96);
        buf.extend_from_slice(b"ProofCash_ChanVoucher_v1");
        buf.extend_from_slice(&self.channel_id);
        buf.extend_from_slice(&self.chain_id);
        buf.extend_from_slice(&self.cumulative_amount_pj.to_le_bytes());
        buf.extend_from_slice(&self.seq.to_le_bytes());
        blake3_digest(&buf)
    }
}

/// Cooperative close signed by BOTH payer and payee for instant 1-block settlement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelClose {
    pub channel_id: [u8; 32],
    pub chain_id: [u8; 16],
    pub payee_amount_pj: PicoJoules,
    pub payer_refund_pj: PicoJoules,
    pub seq: u64,
    #[serde(with = "sig64_serde")]
    pub payer_signature: [u8; 64],
    #[serde(with = "sig64_serde")]
    pub payee_signature: [u8; 64],
}

impl ChannelClose {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(120);
        buf.extend_from_slice(b"ProofCash_ChanClose_v1");
        buf.extend_from_slice(&self.channel_id);
        buf.extend_from_slice(&self.chain_id);
        buf.extend_from_slice(&self.payee_amount_pj.to_le_bytes());
        buf.extend_from_slice(&self.payer_refund_pj.to_le_bytes());
        buf.extend_from_slice(&self.seq.to_le_bytes());
        blake3_digest(&buf)
    }
}

/// Unilateral force-close or dispute update submitted by the payee with a payer-signed voucher.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelForceClose {
    pub channel_id: [u8; 32],
    pub chain_id: [u8; 16],
    pub voucher: ChannelVoucher,
    #[serde(with = "sig64_serde")]
    pub payee_signature: [u8; 64],
}

impl ChannelForceClose {
    pub fn payee_signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(120);
        buf.extend_from_slice(b"ProofCash_ChanForce_v1");
        buf.extend_from_slice(&self.channel_id);
        buf.extend_from_slice(&self.chain_id);
        buf.extend_from_slice(&self.voucher.signing_digest());
        blake3_digest(&buf)
    }
}

/// Permissionless finalization after `unlock_height` (dispute) or `expiry_height` (abandoned open channel).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelFinalize {
    pub channel_id: [u8; 32],
    pub chain_id: [u8; 16],
}

/// Tagged on-chain payment channel state transition action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelAction {
    Open(ChannelOpen),
    Close(ChannelClose),
    ForceClose(ChannelForceClose),
    Finalize(ChannelFinalize),
}

impl ChannelAction {
    pub fn channel_id(&self) -> &[u8; 32] {
        match self {
            ChannelAction::Open(o) => &o.channel_id,
            ChannelAction::Close(c) => &c.channel_id,
            ChannelAction::ForceClose(f) => &f.channel_id,
            ChannelAction::Finalize(fin) => &fin.channel_id,
        }
    }

    pub fn chain_id(&self) -> &[u8; 16] {
        match self {
            ChannelAction::Open(o) => &o.chain_id,
            ChannelAction::Close(c) => &c.chain_id,
            ChannelAction::ForceClose(f) => &f.chain_id,
            ChannelAction::Finalize(fin) => &fin.chain_id,
        }
    }
}

/// Lifecycle state of an active or closed Layer-1 payment channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelStatus {
    Open,
    Disputing {
        unlock_height: u64,
        highest_seq: u64,
        claimed_payee_pj: PicoJoules,
    },
    Closed {
        payee_paid_pj: PicoJoules,
        payer_refunded_pj: PicoJoules,
        cooperative: bool,
    },
}

/// Canonical on-chain record for a unidirectional payment channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelState {
    pub channel_id: [u8; 32],
    pub chain_id: [u8; 16],
    pub payer_pubkey: [u8; 32],
    pub payee_pubkey: [u8; 32],
    pub deposit_pj: PicoJoules,
    pub dispute_window_blocks: u64,
    pub opened_height: u64,
    pub expiry_height: u64,
    pub status: ChannelStatus,
}

/// Structured outcome returned after applying a valid `ChannelAction`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelTransitionResult {
    pub channel_id: [u8; 32],
    pub new_status: ChannelStatus,
}

/// Exhaustive consensus error codes for L1 payment channel transitions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelError {
    ChainIdMismatch,
    ChannelAlreadyExists,
    ChannelNotFound,
    ChannelAlreadyClosed,
    ZeroDeposit,
    IdenticalParties,
    DisputeWindowTooShort { provided: u64, minimum: u64 },
    InvalidExpiry { expiry_height: u64, current_height: u64 },
    InvalidPayerSignature,
    InvalidPayeeSignature,
    ConservationViolation { deposit_pj: u128, payee_pj: u128, refund_pj: u128 },
    VoucherExceedsDeposit { claimed_pj: u128, deposit_pj: u128 },
    VoucherChannelMismatch,
    StaleSequence { provided: u64, highest: u64 },
    MonotonicityViolation { claimed_pj: u128, previous_pj: u128 },
    DisputeWindowActive { current_height: u64, unlock_height: u64 },
    ChannelNotExpired { current_height: u64, expiry_height: u64 },
}

impl std::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl std::error::Error for ChannelError {}

/// Convenience wrapper validating against a network name (`"mainnet"` or `"testnet"`).
pub fn validate_and_apply_channel_action_for_network(
    channels: &mut HashMap<[u8; 32], ChannelState>,
    action: &ChannelAction,
    current_height: u64,
    network: &str,
) -> Result<ChannelTransitionResult, ChannelError> {
    let expected = chain_id_for_network(network);
    validate_and_apply_channel_action(channels, action, current_height, &expected)
}

/// Deterministically validates and applies a single `ChannelAction` to `channels`.
/// Never mutates `channels` if validation fails.
pub fn validate_and_apply_channel_action(
    channels: &mut HashMap<[u8; 32], ChannelState>,
    action: &ChannelAction,
    current_height: u64,
    expected_chain_id: &[u8; 16],
) -> Result<ChannelTransitionResult, ChannelError> {
    if action.chain_id() != expected_chain_id {
        return Err(ChannelError::ChainIdMismatch);
    }

    match action {
        ChannelAction::Open(open) => {
            if channels.contains_key(&open.channel_id) {
                return Err(ChannelError::ChannelAlreadyExists);
            }
            if open.deposit_pj == 0 {
                return Err(ChannelError::ZeroDeposit);
            }
            if open.payer_pubkey == open.payee_pubkey {
                return Err(ChannelError::IdenticalParties);
            }
            if open.dispute_window_blocks < MIN_CHANNEL_DISPUTE_BLOCKS {
                return Err(ChannelError::DisputeWindowTooShort {
                    provided: open.dispute_window_blocks,
                    minimum: MIN_CHANNEL_DISPUTE_BLOCKS,
                });
            }
            if open.expiry_height <= current_height {
                return Err(ChannelError::InvalidExpiry {
                    expiry_height: open.expiry_height,
                    current_height,
                });
            }
            let digest = open.signing_digest();
            if !verify_babyjubjub_schnorr(&open.payer_pubkey, &digest, &open.payer_signature) {
                return Err(ChannelError::InvalidPayerSignature);
            }
            let state = ChannelState {
                channel_id: open.channel_id,
                chain_id: open.chain_id,
                payer_pubkey: open.payer_pubkey,
                payee_pubkey: open.payee_pubkey,
                deposit_pj: open.deposit_pj,
                dispute_window_blocks: open.dispute_window_blocks,
                opened_height: current_height,
                expiry_height: open.expiry_height,
                status: ChannelStatus::Open,
            };
            let new_status = state.status.clone();
            channels.insert(open.channel_id, state);
            Ok(ChannelTransitionResult {
                channel_id: open.channel_id,
                new_status,
            })
        }

        ChannelAction::Close(close) => {
            let state = channels
                .get(&close.channel_id)
                .ok_or(ChannelError::ChannelNotFound)?;
            match state.status {
                ChannelStatus::Open | ChannelStatus::Disputing { .. } => {}
                ChannelStatus::Closed { .. } => return Err(ChannelError::ChannelAlreadyClosed),
            }
            let sum = close.payee_amount_pj.checked_add(close.payer_refund_pj);
            if sum != Some(state.deposit_pj) {
                return Err(ChannelError::ConservationViolation {
                    deposit_pj: state.deposit_pj,
                    payee_pj: close.payee_amount_pj,
                    refund_pj: close.payer_refund_pj,
                });
            }
            let digest = close.signing_digest();
            if !verify_babyjubjub_schnorr(&state.payer_pubkey, &digest, &close.payer_signature) {
                return Err(ChannelError::InvalidPayerSignature);
            }
            if !verify_babyjubjub_schnorr(&state.payee_pubkey, &digest, &close.payee_signature) {
                return Err(ChannelError::InvalidPayeeSignature);
            }
            let new_status = ChannelStatus::Closed {
                payee_paid_pj: close.payee_amount_pj,
                payer_refunded_pj: close.payer_refund_pj,
                cooperative: true,
            };
            channels.get_mut(&close.channel_id).unwrap().status = new_status.clone();
            Ok(ChannelTransitionResult {
                channel_id: close.channel_id,
                new_status,
            })
        }

        ChannelAction::ForceClose(fc) => {
            let state = channels
                .get(&fc.channel_id)
                .ok_or(ChannelError::ChannelNotFound)?;
            if fc.voucher.channel_id != fc.channel_id || fc.voucher.chain_id != fc.chain_id {
                return Err(ChannelError::VoucherChannelMismatch);
            }
            if fc.voucher.cumulative_amount_pj > state.deposit_pj {
                return Err(ChannelError::VoucherExceedsDeposit {
                    claimed_pj: fc.voucher.cumulative_amount_pj,
                    deposit_pj: state.deposit_pj,
                });
            }
            let unlock_height = match state.status {
                ChannelStatus::Open => current_height.saturating_add(state.dispute_window_blocks),
                ChannelStatus::Disputing {
                    unlock_height,
                    highest_seq,
                    claimed_payee_pj,
                } => {
                    if current_height >= unlock_height {
                        return Err(ChannelError::DisputeWindowActive {
                            current_height,
                            unlock_height,
                        });
                    }
                    if fc.voucher.seq <= highest_seq {
                        return Err(ChannelError::StaleSequence {
                            provided: fc.voucher.seq,
                            highest: highest_seq,
                        });
                    }
                    if fc.voucher.cumulative_amount_pj < claimed_payee_pj {
                        return Err(ChannelError::MonotonicityViolation {
                            claimed_pj: fc.voucher.cumulative_amount_pj,
                            previous_pj: claimed_payee_pj,
                        });
                    }
                    // Keep original unlock_height so neither side can extend lock indefinitely
                    unlock_height
                }
                ChannelStatus::Closed { .. } => return Err(ChannelError::ChannelAlreadyClosed),
            };
            let v_digest = fc.voucher.signing_digest();
            if !verify_babyjubjub_schnorr(&state.payer_pubkey, &v_digest, &fc.voucher.payer_signature)
            {
                return Err(ChannelError::InvalidPayerSignature);
            }
            let p_digest = fc.payee_signing_digest();
            if !verify_babyjubjub_schnorr(&state.payee_pubkey, &p_digest, &fc.payee_signature) {
                return Err(ChannelError::InvalidPayeeSignature);
            }
            let new_status = ChannelStatus::Disputing {
                unlock_height,
                highest_seq: fc.voucher.seq,
                claimed_payee_pj: fc.voucher.cumulative_amount_pj,
            };
            channels.get_mut(&fc.channel_id).unwrap().status = new_status.clone();
            Ok(ChannelTransitionResult {
                channel_id: fc.channel_id,
                new_status,
            })
        }

        ChannelAction::Finalize(fin) => {
            let state = channels
                .get(&fin.channel_id)
                .ok_or(ChannelError::ChannelNotFound)?;
            let new_status = match state.status {
                ChannelStatus::Disputing {
                    unlock_height,
                    claimed_payee_pj,
                    ..
                } => {
                    if current_height < unlock_height {
                        return Err(ChannelError::DisputeWindowActive {
                            current_height,
                            unlock_height,
                        });
                    }
                    ChannelStatus::Closed {
                        payee_paid_pj: claimed_payee_pj,
                        payer_refunded_pj: state.deposit_pj - claimed_payee_pj,
                        cooperative: false,
                    }
                }
                ChannelStatus::Open => {
                    if current_height < state.expiry_height {
                        return Err(ChannelError::ChannelNotExpired {
                            current_height,
                            expiry_height: state.expiry_height,
                        });
                    }
                    // Abandoned open channel refunds 100% of deposit to payer
                    ChannelStatus::Closed {
                        payee_paid_pj: 0,
                        payer_refunded_pj: state.deposit_pj,
                        cooperative: false,
                    }
                }
                ChannelStatus::Closed { .. } => return Err(ChannelError::ChannelAlreadyClosed),
            };
            channels.get_mut(&fin.channel_id).unwrap().status = new_status.clone();
            Ok(ChannelTransitionResult {
                channel_id: fin.channel_id,
                new_status,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proofcash_crypto::BabyJubjubKeypair;

    fn test_keys() -> (BabyJubjubKeypair, BabyJubjubKeypair) {
        (
            BabyJubjubKeypair::generate_deterministic(b"channel_payer_seed_v1"),
            BabyJubjubKeypair::generate_deterministic(b"channel_payee_seed_v1"),
        )
    }

    fn signed_open(
        channel_id: [u8; 32],
        chain_id: [u8; 16],
        payer: &BabyJubjubKeypair,
        payee: &BabyJubjubKeypair,
        deposit_pj: u128,
        dispute_window_blocks: u64,
        expiry_height: u64,
    ) -> ChannelOpen {
        let mut open = ChannelOpen {
            channel_id,
            chain_id,
            payer_pubkey: payer.public_point,
            payee_pubkey: payee.public_point,
            deposit_pj,
            dispute_window_blocks,
            expiry_height,
            payer_signature: [0u8; 64],
        };
        open.payer_signature = payer.sign_message(&open.signing_digest());
        open
    }

    fn signed_voucher(
        channel_id: [u8; 32],
        chain_id: [u8; 16],
        payer: &BabyJubjubKeypair,
        cumulative_amount_pj: u128,
        seq: u64,
    ) -> ChannelVoucher {
        let mut v = ChannelVoucher {
            channel_id,
            chain_id,
            cumulative_amount_pj,
            seq,
            payer_signature: [0u8; 64],
        };
        v.payer_signature = payer.sign_message(&v.signing_digest());
        v
    }

    fn signed_force_close(
        voucher: ChannelVoucher,
        payee: &BabyJubjubKeypair,
    ) -> ChannelForceClose {
        let mut fc = ChannelForceClose {
            channel_id: voucher.channel_id,
            chain_id: voucher.chain_id,
            voucher,
            payee_signature: [0u8; 64],
        };
        fc.payee_signature = payee.sign_message(&fc.payee_signing_digest());
        fc
    }

    #[test]
    fn test_cooperative_channel_open_and_instant_close() {
        let (payer, payee) = test_keys();
        let net = "testnet";
        let cid = chain_id_for_network(net);
        let ch_id = [0x11u8; 32];
        let mut channels = HashMap::new();

        let open = signed_open(ch_id, cid, &payer, &payee, 1_000_000, DEFAULT_CHANNEL_DISPUTE_BLOCKS, 500);
        assert!(validate_and_apply_channel_action_for_network(&mut channels, &ChannelAction::Open(open), 10, net).is_ok());

        // Cooperative close settles immediately at block 11 (zero wait!)
        let mut close = ChannelClose {
            channel_id: ch_id,
            chain_id: cid,
            payee_amount_pj: 250_000,
            payer_refund_pj: 750_000,
            seq: 42,
            payer_signature: [0u8; 64],
            payee_signature: [0u8; 64],
        };
        let d = close.signing_digest();
        close.payer_signature = payer.sign_message(&d);
        close.payee_signature = payee.sign_message(&d);

        let res = validate_and_apply_channel_action_for_network(&mut channels, &ChannelAction::Close(close.clone()), 11, net).unwrap();
        assert_eq!(
            res.new_status,
            ChannelStatus::Closed {
                payee_paid_pj: 250_000,
                payer_refunded_pj: 750_000,
                cooperative: true,
            }
        );
        // Closing twice must fail
        assert_eq!(
            validate_and_apply_channel_action_for_network(&mut channels, &ChannelAction::Close(close), 12, net),
            Err(ChannelError::ChannelAlreadyClosed)
        );
    }

    #[test]
    fn test_unilateral_force_close_dispute_update_and_finalize() {
        let (payer, payee) = test_keys();
        let cid = chain_id_for_network("mainnet");
        let ch_id = [0x22u8; 32];
        let mut channels = HashMap::new();

        let open = signed_open(ch_id, cid, &payer, &payee, 1_000_000, DEFAULT_CHANNEL_DISPUTE_BLOCKS, 1_000);
        validate_and_apply_channel_action(&mut channels, &ChannelAction::Open(open), 100, &cid).unwrap();

        // Force-close with voucher seq=1 (100_000 pJ) -> unlock_height = 100 + 144 = 244
        let v1 = signed_voucher(ch_id, cid, &payer, 100_000, 1);
        let fc1 = signed_force_close(v1, &payee);
        let r1 = validate_and_apply_channel_action(&mut channels, &ChannelAction::ForceClose(fc1), 100, &cid).unwrap();
        assert_eq!(
            r1.new_status,
            ChannelStatus::Disputing {
                unlock_height: 244,
                highest_seq: 1,
                claimed_payee_pj: 100_000,
            }
        );

        // Stale seq=1 or lower cumulative amount must be rejected
        let v_stale = signed_voucher(ch_id, cid, &payer, 200_000, 1);
        assert_eq!(
            validate_and_apply_channel_action(&mut channels, &ChannelAction::ForceClose(signed_force_close(v_stale, &payee)), 120, &cid),
            Err(ChannelError::StaleSequence { provided: 1, highest: 1 })
        );
        let v_dec = signed_voucher(ch_id, cid, &payer, 50_000, 2);
        assert_eq!(
            validate_and_apply_channel_action(&mut channels, &ChannelAction::ForceClose(signed_force_close(v_dec, &payee)), 120, &cid),
            Err(ChannelError::MonotonicityViolation { claimed_pj: 50_000, previous_pj: 100_000 })
        );

        // Higher voucher seq=5 (400_000 pJ) updates claim while preserving original unlock_height = 244
        let v5 = signed_voucher(ch_id, cid, &payer, 400_000, 5);
        let r2 = validate_and_apply_channel_action(&mut channels, &ChannelAction::ForceClose(signed_force_close(v5, &payee)), 150, &cid).unwrap();
        assert_eq!(
            r2.new_status,
            ChannelStatus::Disputing {
                unlock_height: 244,
                highest_seq: 5,
                claimed_payee_pj: 400_000,
            }
        );

        // Premature finalize at block 243 must fail
        let fin = ChannelAction::Finalize(ChannelFinalize { channel_id: ch_id, chain_id: cid });
        assert_eq!(
            validate_and_apply_channel_action(&mut channels, &fin, 243, &cid),
            Err(ChannelError::DisputeWindowActive { current_height: 243, unlock_height: 244 })
        );

        // Finalize at block 244 succeeds with exact split
        let done = validate_and_apply_channel_action(&mut channels, &fin, 244, &cid).unwrap();
        assert_eq!(
            done.new_status,
            ChannelStatus::Closed {
                payee_paid_pj: 400_000,
                payer_refunded_pj: 600_000,
                cooperative: false,
            }
        );
    }

    #[test]
    fn test_channel_adversarial_rejections_and_expiry_refund() {
        let (payer, payee) = test_keys();
        let main_cid = chain_id_for_network("mainnet");
        let test_cid = chain_id_for_network("testnet");
        let ch_id = [0x33u8; 32];
        let mut channels = HashMap::new();

        // Cross-chain replay rejected
        let test_open = signed_open(ch_id, test_cid, &payer, &payee, 500, DEFAULT_CHANNEL_DISPUTE_BLOCKS, 200);
        assert_eq!(
            validate_and_apply_channel_action(&mut channels, &ChannelAction::Open(test_open), 10, &main_cid),
            Err(ChannelError::ChainIdMismatch)
        );

        // Dispute window below MAX_REORG_DEPTH (32) rejected
        let short_open = signed_open(ch_id, main_cid, &payer, &payee, 500, 10, 200);
        assert_eq!(
            validate_and_apply_channel_action(&mut channels, &ChannelAction::Open(short_open), 10, &main_cid),
            Err(ChannelError::DisputeWindowTooShort { provided: 10, minimum: 32 })
        );

        // Valid open then test inflation close, over-deposit voucher, premature expiry, and full refund
        let open = signed_open(ch_id, main_cid, &payer, &payee, 500, DEFAULT_CHANNEL_DISPUTE_BLOCKS, 200);
        validate_and_apply_channel_action(&mut channels, &ChannelAction::Open(open), 10, &main_cid).unwrap();

        let mut bad_close = ChannelClose {
            channel_id: ch_id,
            chain_id: main_cid,
            payee_amount_pj: 400,
            payer_refund_pj: 200, // 600 > 500!
            seq: 1,
            payer_signature: [0u8; 64],
            payee_signature: [0u8; 64],
        };
        let d = bad_close.signing_digest();
        bad_close.payer_signature = payer.sign_message(&d);
        bad_close.payee_signature = payee.sign_message(&d);
        assert!(matches!(
            validate_and_apply_channel_action(&mut channels, &ChannelAction::Close(bad_close), 15, &main_cid),
            Err(ChannelError::ConservationViolation { .. })
        ));

        let v_over = signed_voucher(ch_id, main_cid, &payer, 501, 1);
        assert!(matches!(
            validate_and_apply_channel_action(&mut channels, &ChannelAction::ForceClose(signed_force_close(v_over, &payee)), 15, &main_cid),
            Err(ChannelError::VoucherExceedsDeposit { .. })
        ));

        let fin = ChannelAction::Finalize(ChannelFinalize { channel_id: ch_id, chain_id: main_cid });
        assert_eq!(
            validate_and_apply_channel_action(&mut channels, &fin, 199, &main_cid),
            Err(ChannelError::ChannelNotExpired { current_height: 199, expiry_height: 200 })
        );
        let refund = validate_and_apply_channel_action(&mut channels, &fin, 200, &main_cid).unwrap();
        assert_eq!(
            refund.new_status,
            ChannelStatus::Closed {
                payee_paid_pj: 0,
                payer_refunded_pj: 500,
                cooperative: false,
            }
        );
    }
}
