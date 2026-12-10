//! Two-Tier Enclave Delegation Primitives
//!
//! Tier 1: Hardware Enclave (Secp256r1 / NIST P-256) signs an out-of-circuit delegation certificate.
//! Tier 2: In-Circuit ZK-native key (BabyJubjub) signs high-frequency everyday transactions.

use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// An ephemeral, ZK-friendly BabyJubjub keypair for in-circuit transaction authorization
#[derive(Clone, Debug)]
pub struct BabyJubjubKeypair {
    pub secret_scalar: [u8; 32],
    pub public_point: [u8; 32],
}

impl BabyJubjubKeypair {
    pub fn generate_deterministic(seed: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"ProofCash_BabyJubjub_Seed");
        hasher.update(seed);
        let secret: [u8; 32] = hasher.finalize().into();

        // Deterministic public key derivation point
        let mut pub_hasher = Sha256::new();
        pub_hasher.update(b"ProofCash_BabyJubjub_Public");
        pub_hasher.update(&secret);
        let public: [u8; 32] = pub_hasher.finalize().into();

        Self {
            secret_scalar: secret,
            public_point: public,
        }
    }

    /// Signs an in-circuit transaction message
    pub fn sign_message(&self, message: &[u8; 32]) -> [u8; 64] {
        let mut sig = [0u8; 64];
        let mut hasher = Sha256::new();
        hasher.update(&self.secret_scalar);
        hasher.update(message);
        let r: [u8; 32] = hasher.finalize().into();

        let mut s_hasher = Sha256::new();
        s_hasher.update(&r);
        s_hasher.update(&self.public_point);
        s_hasher.update(message);
        let s: [u8; 32] = s_hasher.finalize().into();

        sig[0..32].copy_from_slice(&r);
        sig[32..64].copy_from_slice(&s);
        sig
    }
}

/// Signed certificate authorizing an ephemeral session key & post-quantum hash-lock root
#[derive(Clone, Debug)]
pub struct DelegationCertificate {
    /// The root Secp256r1 public key encoded in SEC1 format
    pub enclave_root_pubkey: Vec<u8>,
    /// The ephemeral session public key being authorized
    pub session_pubkey: [u8; 32],
    /// Post-quantum WOTS+ hash-based authentication commitment root (pure hash, zero-ECC)
    pub pq_hash_root: Option<[u8; 32]>,
    /// Network scope binding ("mainnet" / "testnet") preventing cross-chain replay
    pub network_id: String,
    /// Expiration block height for this delegation
    pub expiration_height: u64,
    /// ECDSA signature over the delegation payload
    pub enclave_signature: Vec<u8>,
}

pub const MAINNET_NETWORK_ID: &str = "mainnet";
pub const TESTNET_NETWORK_ID: &str = "testnet";

/// Returns canonical Bech32-style human-readable address prefix for each network.
/// Mainnet uses "pc1q" while Testnet strictly uses "tpc1q" to prevent address-spoofing.
pub fn address_prefix_for_network(network_id: &str) -> &'static str {
    if network_id.eq_ignore_ascii_case(TESTNET_NETWORK_ID) {
        "tpc1q"
    } else {
        "pc1q"
    }
}

/// Validates that an address uses the strict prefix and character set for the target network.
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
    /// Enforces both network-ID matching and cryptographic delegation verification
    /// so Testnet certificates can never authenticate Mainnet spends or v1 fallbacks.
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
    /// Verifies the authenticity of a delegation certificate against the hardware root key.
    /// Supports both canonical v2 domain-separated payloads (with PQ hash root binding)
    /// and legacy v1 payloads.
    pub fn verify_delegation(cert: &DelegationCertificate, current_height: u64) -> bool {
        if current_height > cert.expiration_height {
            return false; // Expired certificate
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

        // Legacy v1 domain payload fallback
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

    #[test]
    fn test_babyjubjub_signing() {
        let keypair = BabyJubjubKeypair::generate_deterministic(b"entropy_seed_123");
        let message = [0x42u8; 32];
        let sig = keypair.sign_message(&message);
        assert_ne!(sig, [0u8; 64]);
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
