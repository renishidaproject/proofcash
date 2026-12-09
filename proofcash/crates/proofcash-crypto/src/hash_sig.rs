//! Stateless & One-Time Hash-Based Post-Quantum Authentication (WOTS+)
//!
//! Pure hash-based signature scheme operating strictly over SHA-256 / Goldilocks
//! digests with zero elliptic-curve or structured-lattice assumptions.
//! Provides unconditional single-use spend authorization resilient against both
//! discrete-logarithm and lattice reduction attacks.

use sha2::{Digest, Sha256};

/// Winternitz base-16 parameter (w = 16, 4 bits per digit)
pub const WOTS_W: usize = 16;
/// Number of message digits for a 256-bit (32-byte) digest: 256 / 4 = 64
pub const WOTS_LEN1: usize = 64;
/// Number of checksum digits: floor(log16(64 * 15)) + 1 = 3
pub const WOTS_LEN2: usize = 3;
/// Total WOTS+ hash chains
pub const WOTS_TOTAL_CHAINS: usize = WOTS_LEN1 + WOTS_LEN2; // 67

/// Computes deterministic chained hash step: H^steps(domain || seed || chain_idx || step_idx || val)
fn hash_chain(val: &[u8; 32], domain_seed: &[u8; 32], chain_idx: usize, start_step: usize, steps: usize) -> [u8; 32] {
    let mut cur = *val;
    for s in start_step..(start_step + steps) {
        let mut hasher = Sha256::new();
        hasher.update(b"ProofCash_WOTS_Chain_v1");
        hasher.update(domain_seed);
        hasher.update(&(chain_idx as u16).to_le_bytes());
        hasher.update(&(s as u16).to_le_bytes());
        hasher.update(&cur);
        cur = hasher.finalize().into();
    }
    cur
}

/// Converts a 32-byte digest into base-16 digits plus Winternitz checksum digits
pub fn extract_wots_digits(msg_digest: &[u8; 32]) -> [u8; WOTS_TOTAL_CHAINS] {
    let mut digits = [0u8; WOTS_TOTAL_CHAINS];
    let mut csum: u32 = 0;

    for i in 0..32 {
        let hi = (msg_digest[i] >> 4) & 0x0F;
        let lo = msg_digest[i] & 0x0F;
        digits[i * 2] = hi;
        digits[i * 2 + 1] = lo;
        csum += (WOTS_W as u32 - 1) - (hi as u32);
        csum += (WOTS_W as u32 - 1) - (lo as u32);
    }

    // Encode 3-nibble base-16 checksum in big-endian nibble order
    digits[64] = ((csum >> 8) & 0x0F) as u8;
    digits[65] = ((csum >> 4) & 0x0F) as u8;
    digits[66] = (csum & 0x0F) as u8;
    digits
}

/// Ephemeral Hash-Based Keypair (Single-Use WOTS+)
#[derive(Clone, Debug)]
pub struct HashAuthKeypair {
    pub domain_seed: [u8; 32],
    pub secret_chains: [[u8; 32]; WOTS_TOTAL_CHAINS],
    pub public_chains: [[u8; 32]; WOTS_TOTAL_CHAINS],
    pub pubkey_commitment: [u8; 32],
    pub consumed: bool,
}

impl HashAuthKeypair {
    /// Deterministically derives a WOTS+ one-time hash keypair from entropy seed and epoch index
    pub fn generate(entropy_seed: &[u8], epoch_index: u64) -> Self {
        let mut domain_hasher = Sha256::new();
        domain_hasher.update(b"ProofCash_WOTS_Domain_v1");
        domain_hasher.update(entropy_seed);
        domain_hasher.update(&epoch_index.to_le_bytes());
        let domain_seed: [u8; 32] = domain_hasher.finalize().into();

        let mut secret_chains = [[0u8; 32]; WOTS_TOTAL_CHAINS];
        let mut public_chains = [[0u8; 32]; WOTS_TOTAL_CHAINS];
        let mut root_hasher = Sha256::new();
        root_hasher.update(b"ProofCash_WOTS_PK_Root_v1");
        root_hasher.update(&domain_seed);

        for idx in 0..WOTS_TOTAL_CHAINS {
            let mut sk_hasher = Sha256::new();
            sk_hasher.update(b"ProofCash_WOTS_SK_v1");
            sk_hasher.update(entropy_seed);
            sk_hasher.update(&epoch_index.to_le_bytes());
            sk_hasher.update(&(idx as u16).to_le_bytes());
            let sk: [u8; 32] = sk_hasher.finalize().into();
            let pk = hash_chain(&sk, &domain_seed, idx, 0, WOTS_W - 1);

            secret_chains[idx] = sk;
            public_chains[idx] = pk;
            root_hasher.update(&pk);
        }

        let pubkey_commitment: [u8; 32] = root_hasher.finalize().into();

        Self {
            domain_seed,
            secret_chains,
            public_chains,
            pubkey_commitment,
            consumed: false,
        }
    }

    /// Signs a 32-byte message digest and permanently marks the keypair as consumed
    pub fn sign_once(&mut self, msg_digest: &[u8; 32]) -> Result<WotsSignature, &'static str> {
        if self.consumed {
            return Err("ERR_WOTS_KEY_REUSE: One-time hash key already consumed; rotate keypair.");
        }
        self.consumed = true;

        let digits = extract_wots_digits(msg_digest);
        let mut sig_nodes = [[0u8; 32]; WOTS_TOTAL_CHAINS];

        for idx in 0..WOTS_TOTAL_CHAINS {
            let d = digits[idx] as usize;
            sig_nodes[idx] = hash_chain(&self.secret_chains[idx], &self.domain_seed, idx, 0, d);
        }

        Ok(WotsSignature {
            domain_seed: self.domain_seed,
            sig_nodes,
        })
    }
}

/// Pure Hash-Based WOTS+ Signature
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WotsSignature {
    pub domain_seed: [u8; 32],
    pub sig_nodes: [[u8; 32]; WOTS_TOTAL_CHAINS],
}

impl WotsSignature {
    /// Verifies signature against the expected 32-byte WOTS+ public key commitment root
    pub fn verify(&self, msg_digest: &[u8; 32], expected_pubkey_commitment: &[u8; 32]) -> bool {
        let digits = extract_wots_digits(msg_digest);
        let mut root_hasher = Sha256::new();
        root_hasher.update(b"ProofCash_WOTS_PK_Root_v1");
        root_hasher.update(&self.domain_seed);

        for idx in 0..WOTS_TOTAL_CHAINS {
            let d = digits[idx] as usize;
            let remaining = (WOTS_W - 1) - d;
            let derived_pk = hash_chain(&self.sig_nodes[idx], &self.domain_seed, idx, d, remaining);
            root_hasher.update(&derived_pk);
        }

        let computed_root: [u8; 32] = root_hasher.finalize().into();
        computed_root == *expected_pubkey_commitment
    }
}

/// Mempool Commit-Reveal Shield protecting unconfirmed spend preimages from premature exposure
pub fn compute_spend_commit_hash(nullifier: &[u8; 32], auth_root: &[u8; 32], commit_nonce: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ProofCash_CommitReveal_v1");
    hasher.update(nullifier);
    hasher.update(auth_root);
    hasher.update(commit_nonce);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wots_sign_verify_and_anti_reuse() {
        let mut kp = HashAuthKeypair::generate(b"deterministic_vault_entropy_01", 1);
        let msg = [0xABu8; 32];
        let pk_root = kp.pubkey_commitment;

        let sig = kp.sign_once(&msg).expect("First sign should succeed");
        assert!(sig.verify(&msg, &pk_root));

        // Tampered message must fail
        let mut bad_msg = msg;
        bad_msg[0] ^= 0xFF;
        assert!(!sig.verify(&bad_msg, &pk_root));

        // Reusing one-time keypair must fail
        assert!(kp.sign_once(&bad_msg).is_err());
    }
}
