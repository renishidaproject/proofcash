//! # ProofCash Core Data Structures
//!
//! Encapsulates the Extended-UTXO schema, Commutative Delta types,
//! the post-quantum Merkle Mountain Range (MMR), transaction formats,
//! Anti-51% Re-Org Resistance, and Institutional Finance modules (Treasury, View-Keys, Custody, RWAs).

pub mod serde_pubkey33 {
    use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(bytes: &[u8; 33], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        bytes.as_slice().serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 33], D::Error>
    where
        D: Deserializer<'de>,
    {
        let vec = Vec::<u8>::deserialize(deserializer)?;
        vec.try_into()
            .map_err(|v: Vec<u8>| de::Error::invalid_length(v.len(), &"33 bytes"))
    }
}

pub mod serde_pubkey33_vec {
    use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(keys: &[[u8; 33]], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let slices: Vec<&[u8]> = keys.iter().map(|k| k.as_slice()).collect();
        slices.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<[u8; 33]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let vecs = Vec::<Vec<u8>>::deserialize(deserializer)?;
        vecs.into_iter()
            .map(|v| {
                v.try_into()
                    .map_err(|bad: Vec<u8>| de::Error::invalid_length(bad.len(), &"33 bytes"))
            })
            .collect()
    }
}

pub mod block;
pub mod channel;
pub mod custody;
pub mod delta;
pub mod difficulty;
pub mod mmr;
pub mod output;
pub mod reorg;
pub mod rwa;
pub mod transaction;
pub mod treasury;
pub mod view_key;

pub use block::BlockHeader;
pub use channel::{
    validate_and_apply_channel_action, validate_and_apply_channel_action_for_network,
    ChannelAction, ChannelClose, ChannelError, ChannelFinalize, ChannelForceClose, ChannelOpen,
    ChannelState, ChannelStatus, ChannelTransitionResult, ChannelVoucher,
    DEFAULT_CHANNEL_DISPUTE_BLOCKS, MIN_CHANNEL_DISPUTE_BLOCKS,
};
pub use difficulty::{
    compute_median_time_past, next_difficulty_target, validate_block_header_consensus,
    ConsensusError, INITIAL_MAINNET_BLOCK1_TARGET, TARGET_BLOCK_INTERVAL_SECS,
};
pub use custody::{
    aggregate_threshold_custody_signatures, ConsolidatedMpcSignature, MpcCustodianShard,
    PartialThresholdSignature,
};
pub use delta::CommutativeDelta;
pub use mmr::MerkleMountainRange;
pub use output::{Output, PicoJoules, PICO_JOULES_PER_PCASH};
pub use reorg::{
    compute_block_work, compute_branch_cumulative_work, is_epoch_checkpoint,
    select_heavier_branch, select_heavier_branch_adaptive, validate_fork_depth,
    validate_fork_depth_adaptive, EPOCH_LENGTH_BLOCKS, MAX_REORG_DEPTH, MIN_QUORUM_PEERS,
    ReorgError,
};
pub use rwa::RwaAssetDescriptor;
pub use transaction::Transaction;
pub use treasury::{
    validate_treasury_spend, CorporateTreasuryPolicy, ExecutiveAssertion,
    TreasuryDisbursementProposal, TreasuryError,
};
pub use view_key::{
    generate_solvency_attestation, AuditNoteRecord, AuditViewKey, SolvencyAttestationReport,
};
pub use proofcash_crypto::{address_prefix_for_network, validate_network_address};
