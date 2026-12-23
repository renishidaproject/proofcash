//! ProofCash Client / WASM Shielded Spend Prover
//!
//! Zero-extra-dependency `cdylib` + `rlib` crate wrapping the real Goldilocks+Ext2
//! witness-committed DEEP-FRI STARK prover (`ShieldedSpendAir`) with a minimal
//! linear-memory C-ABI so browsers can run real client-side proving via
//! `WebAssembly.instantiate` without `wasm-bindgen` version drift.
//!
//! Wire output (`tx_b64`) is directly accepted by `proofcashd`'s `sendrawtransaction`
//! JSON-RPC endpoint and `PROOFCASH_TX_RAW` P2P gossip message.

use proofcash_circuits::{
    ShieldedSpendAir, SpendPublicInputs, SpendWitness, ZkTransactionProof,
};
use proofcash_core::Transaction;
use proofcash_crypto::{goldilocks_hash, GoldilocksField};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SpendProveRequest {
    pub secret_key_hex: String,
    pub leaf_index: u64,
    pub input_value: u64,
    pub blinding_r_hex: String,
    pub mmr_path_hex: Vec<String>,
    #[serde(default)]
    pub mmr_dirs: Vec<bool>,
    pub state_root_hex: String,
    pub output_values: Vec<u64>,
    pub public_fee: u64,
    #[serde(default)]
    pub net_delta: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendProveResponse {
    pub txid_hex: String,
    pub nullifier_hex: String,
    pub leaf_commitment_hex: String,
    pub tx_b64: String,
    pub proof_bytes_len: usize,
    pub verified_locally: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifyTxResponse {
    pub valid: bool,
    pub txid_hex: Option<String>,
    pub nullifier_hex: Option<String>,
    pub state_root_hex: Option<String>,
    pub public_fee: Option<u64>,
    pub error: Option<String>,
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn hex_decode_32(raw: &str) -> Option<[u8; 32]> {
    let clean = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    if clean.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn b64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let trimmed = input.trim().strip_prefix("b64:").unwrap_or(input.trim());
    let clean: Vec<u8> = trimmed.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let v0 = val(chunk[0])?;
        let v1 = val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        let v2 = if pad2 { 0 } else { val(chunk[2])? };
        let v3 = if pad3 { 0 } else { val(chunk[3])? };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((n & 0xFF) as u8);
        }
    }
    Some(out)
}

fn split_u64_limbs(value: u64) -> [GoldilocksField; 4] {
    [
        GoldilocksField::new(value & 0xFFFF),
        GoldilocksField::new((value >> 16) & 0xFFFF),
        GoldilocksField::new((value >> 32) & 0xFFFF),
        GoldilocksField::new((value >> 48) & 0xFFFF),
    ]
}

/// Computes the canonical Goldilocks Poseidon2 note commitment `H(value_le, blinding_r)`.
pub fn compute_note_commitment(value: u64, blinding_r: &[u8; 32]) -> [u8; 32] {
    ShieldedSpendAir::compute_note_commitment(value, blinding_r)
}

/// Computes the canonical Goldilocks Poseidon2 spend nullifier `H(secret_key, leaf_index_le)`.
pub fn compute_nullifier(secret_key: &[u8; 32], leaf_index: u64) -> [u8; 32] {
    let mut idx_bytes = [0u8; 32];
    idx_bytes[0..8].copy_from_slice(&leaf_index.to_le_bytes());
    goldilocks_hash(secret_key, &idx_bytes)
}

/// Proves a shielded spend request JSON into a `b64:`-framed binary `Transaction`
/// carrying a real MMR-bound DEEP-FRI `ZkTransactionProof`.
pub fn prove_spend_tx_json(req_json: &str) -> Result<String, String> {
    let req: SpendProveRequest =
        serde_json::from_str(req_json).map_err(|e| format!("ERR_BAD_REQUEST_JSON: {}", e))?;

    let sk = hex_decode_32(&req.secret_key_hex)
        .ok_or_else(|| "ERR_INVALID_SECRET_KEY_HEX".to_string())?;
    let blinding_r = hex_decode_32(&req.blinding_r_hex)
        .ok_or_else(|| "ERR_INVALID_BLINDING_HEX".to_string())?;
    let state_root = hex_decode_32(&req.state_root_hex)
        .ok_or_else(|| "ERR_INVALID_STATE_ROOT_HEX".to_string())?;

    let mut mmr_path = Vec::with_capacity(req.mmr_path_hex.len());
    for s in &req.mmr_path_hex {
        mmr_path.push(hex_decode_32(s).ok_or_else(|| "ERR_INVALID_MMR_PATH_HEX".to_string())?);
    }

    let nullifier = compute_nullifier(&sk, req.leaf_index);
    let leaf_commitment = compute_note_commitment(req.input_value, &blinding_r);
    let output_limbs = req
        .output_values
        .iter()
        .copied()
        .map(split_u64_limbs)
        .collect();

    let witness = SpendWitness {
        secret_key: sk,
        leaf_index: req.leaf_index,
        input_value: req.input_value,
        blinding_r,
        mmr_path,
        mmr_dirs: req.mmr_dirs,
        output_limbs,
    };
    let public = SpendPublicInputs {
        nullifier,
        state_root,
        output_values: req.output_values,
        public_fee: req.public_fee,
        net_delta: req.net_delta,
    };

    let zk = ShieldedSpendAir::prove_transaction(&witness, &public)
        .map_err(|e| format!("ERR_PROVE_FAILED: {}", e))?;
    let verified_locally = ShieldedSpendAir::verify_transaction_proof(&zk);
    if !verified_locally {
        return Err("ERR_LOCAL_SELF_VERIFY_FAILED".to_string());
    }

    let zk_bytes =
        bincode::serialize(&zk).map_err(|e| format!("ERR_ZK_SERIALIZE_FAILED: {}", e))?;
    let proof_bytes_len = zk_bytes.len();
    let tx = Transaction {
        nullifiers: vec![nullifier],
        outputs: vec![],
        commutative_deltas: vec![],
        public_fee: req.public_fee as u128,
        zk_proof: zk_bytes,
    };
    let txid_hex = format!("0x{}", hex_encode(&tx.txid()));
    let tx_bytes =
        bincode::serialize(&tx).map_err(|e| format!("ERR_TX_SERIALIZE_FAILED: {}", e))?;
    let tx_b64 = format!("b64:{}", b64_encode(&tx_bytes));

    let resp = SpendProveResponse {
        txid_hex,
        nullifier_hex: format!("0x{}", hex_encode(&nullifier)),
        leaf_commitment_hex: format!("0x{}", hex_encode(&leaf_commitment)),
        tx_b64,
        proof_bytes_len,
        verified_locally,
    };
    serde_json::to_string(&resp).map_err(|e| format!("ERR_RESP_SERIALIZE_FAILED: {}", e))
}

/// Decodes and cryptographically verifies a `b64:`-framed binary `Transaction`.
pub fn verify_spend_tx_json(tx_b64: &str) -> String {
    let fail = |msg: &str| {
        serde_json::to_string(&VerifyTxResponse {
            valid: false,
            txid_hex: None,
            nullifier_hex: None,
            state_root_hex: None,
            public_fee: None,
            error: Some(msg.to_string()),
        })
        .unwrap_or_else(|_| r#"{"valid":false,"error":"serialize_error"}"#.to_string())
    };

    let Some(raw) = b64_decode(tx_b64) else {
        return fail("ERR_INVALID_BASE64");
    };
    let Ok(tx) = bincode::deserialize::<Transaction>(&raw) else {
        return fail("ERR_INVALID_TX_BINCODE");
    };
    if !tx.is_structurally_valid() || tx.zk_proof.is_empty() {
        return fail("ERR_TX_MISSING_PROOF");
    }
    let Ok(zk) = bincode::deserialize::<ZkTransactionProof>(&tx.zk_proof) else {
        return fail("ERR_INVALID_ZK_BINCODE");
    };
    if tx.nullifiers.len() != 1 || tx.nullifiers[0] != zk.public_inputs.nullifier {
        return fail("ERR_NULLIFIER_MISMATCH");
    }
    if (zk.public_inputs.public_fee as u128) != tx.public_fee {
        return fail("ERR_FEE_MISMATCH");
    }
    if !ShieldedSpendAir::verify_transaction_proof(&zk) {
        return fail("ERR_STARK_VERIFICATION_FAILED");
    }
    let resp = VerifyTxResponse {
        valid: true,
        txid_hex: Some(format!("0x{}", hex_encode(&tx.txid()))),
        nullifier_hex: Some(format!("0x{}", hex_encode(&zk.public_inputs.nullifier))),
        state_root_hex: Some(format!("0x{}", hex_encode(&zk.public_inputs.state_root))),
        public_fee: Some(zk.public_inputs.public_fee),
        error: None,
    };
    serde_json::to_string(&resp)
        .unwrap_or_else(|_| r#"{"valid":false,"error":"serialize_error"}"#.to_string())
}

// ---------------------------------------------------------------------------
// Minimal Linear-Memory C-ABI for Browser / WASM Hosts (Zero wasm-bindgen dep)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod wasm_entropy {
    extern "C" {
        fn pcash_host_random(ptr: *mut u8, len: usize) -> i32;
    }

    fn fill_from_host(dest: &mut [u8]) -> Result<(), getrandom::Error> {
        let rc = unsafe { pcash_host_random(dest.as_mut_ptr(), dest.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(getrandom::Error::UNSUPPORTED)
        }
    }

    getrandom::register_custom_getrandom!(fill_from_host);
}

thread_local! {
    static LAST_RESULT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static LAST_ERROR: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn store_result(s: String) -> usize {
    LAST_RESULT.with(|buf| {
        let mut b = buf.borrow_mut();
        *b = s.into_bytes();
        b.len()
    })
}

fn store_error(s: String) {
    LAST_ERROR.with(|buf| {
        *buf.borrow_mut() = s.into_bytes();
    });
}

#[no_mangle]
pub extern "C" fn pcash_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len);
    let ptr = v.as_mut_ptr();
    std::mem::forget(v);
    ptr
}

/// # Safety
/// `ptr` must have been returned by `pcash_alloc(len)` and not previously freed.
#[no_mangle]
pub unsafe extern "C" fn pcash_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        drop(Vec::from_raw_parts(ptr, 0, len));
    }
}

#[no_mangle]
pub extern "C" fn pcash_last_result_ptr() -> *const u8 {
    LAST_RESULT.with(|buf| buf.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn pcash_last_result_len() -> usize {
    LAST_RESULT.with(|buf| buf.borrow().len())
}

#[no_mangle]
pub extern "C" fn pcash_last_error_ptr() -> *const u8 {
    LAST_ERROR.with(|buf| buf.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn pcash_last_error_len() -> usize {
    LAST_ERROR.with(|buf| buf.borrow().len())
}

/// Proves a UTF-8 `SpendProveRequest` JSON buffer.
/// Returns result byte length (`> 0`) on success (read via `pcash_last_result_ptr/len`),
/// or `0` on error (read via `pcash_last_error_ptr/len`).
///
/// # Safety
/// `ptr` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn pcash_prove_spend_tx(ptr: *const u8, len: usize) -> usize {
    LAST_ERROR.with(|e| e.borrow_mut().clear());
    if ptr.is_null() || len == 0 {
        store_error("ERR_EMPTY_INPUT".to_string());
        return 0;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    let Ok(req_str) = std::str::from_utf8(slice) else {
        store_error("ERR_INVALID_UTF8".to_string());
        return 0;
    };
    match prove_spend_tx_json(req_str) {
        Ok(resp_json) => store_result(resp_json),
        Err(err) => {
            store_error(err);
            0
        }
    }
}

/// Verifies a UTF-8 `b64:` transaction string.
/// Returns JSON `VerifyTxResponse` byte length via `pcash_last_result_ptr/len`.
///
/// # Safety
/// `ptr` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn pcash_verify_spend_tx(ptr: *const u8, len: usize) -> usize {
    LAST_ERROR.with(|e| e.borrow_mut().clear());
    if ptr.is_null() || len == 0 {
        store_error("ERR_EMPTY_INPUT".to_string());
        return 0;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    let Ok(tx_str) = std::str::from_utf8(slice) else {
        store_error("ERR_INVALID_UTF8".to_string());
        return 0;
    };
    store_result(verify_spend_tx_json(tx_str))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proofcash_core::MerkleMountainRange;

    fn sample_prove_request() -> (SpendProveRequest, [u8; 32]) {
        let sk = [0x44u8; 32];
        let blinding = [0x55u8; 32];
        let input_value = 120_000u64;
        let leaf = compute_note_commitment(input_value, &blinding);
        let mut mmr = MerkleMountainRange::new();
        mmr.append([0x11u8; 32]); // leaf 0 (other user)
        mmr.append(leaf); // leaf 1 (ours)
        mmr.append([0x22u8; 32]); // leaf 2 (odd mountain peak)
        let root = mmr.root();
        let (path, dirs) = mmr.proof_for_leaf(1).unwrap();
        let req = SpendProveRequest {
            secret_key_hex: format!("0x{}", hex_encode(&sk)),
            leaf_index: 1,
            input_value,
            blinding_r_hex: format!("0x{}", hex_encode(&blinding)),
            mmr_path_hex: path.iter().map(|s| format!("0x{}", hex_encode(s))).collect(),
            mmr_dirs: dirs,
            state_root_hex: format!("0x{}", hex_encode(&root)),
            output_values: vec![119_500],
            public_fee: 500,
            net_delta: 0,
        };
        (req, leaf)
    }

    #[test]
    fn wasm_prover_roundtrip_and_tamper_rejection() {
        let (req, leaf) = sample_prove_request();
        let req_json = serde_json::to_string(&req).unwrap();
        let resp_json = prove_spend_tx_json(&req_json).expect("proving should succeed");
        let resp: SpendProveResponse = serde_json::from_str(&resp_json).unwrap();
        assert!(resp.verified_locally);
        assert!(resp.tx_b64.starts_with("b64:"));
        assert_eq!(resp.leaf_commitment_hex, format!("0x{}", hex_encode(&leaf)));
        assert!(resp.proof_bytes_len > 50_000 && resp.proof_bytes_len <= 192_000);

        let verify_ok: VerifyTxResponse =
            serde_json::from_str(&verify_spend_tx_json(&resp.tx_b64)).unwrap();
        assert!(verify_ok.valid);
        assert_eq!(verify_ok.txid_hex.as_deref(), Some(resp.txid_hex.as_str()));
        assert_eq!(verify_ok.public_fee, Some(500));

        // Flip a proof byte inside the transaction payload -> must fail STARK verification
        let mut raw = b64_decode(&resp.tx_b64).unwrap();
        let idx = raw.len() - 1;
        raw[idx] ^= 0xFF;
        let tampered_b64 = format!("b64:{}", b64_encode(&raw));
        let verify_bad: VerifyTxResponse =
            serde_json::from_str(&verify_spend_tx_json(&tampered_b64)).unwrap();
        assert!(!verify_bad.valid);
        assert!(verify_bad.error.is_some());
    }

    #[test]
    fn wasm_prover_rejects_unbalanced_value_and_bad_mmr_root() {
        let (mut bad_val, _) = sample_prove_request();
        bad_val.output_values = vec![120_001]; // exceeds input_value
        let err = prove_spend_tx_json(&serde_json::to_string(&bad_val).unwrap()).unwrap_err();
        assert!(err.contains("ERR_PROVE_FAILED"), "unexpected err: {}", err);

        let (mut bad_root, _) = sample_prove_request();
        bad_root.state_root_hex = format!("0x{}", "aa".repeat(32));
        let err2 = prove_spend_tx_json(&serde_json::to_string(&bad_root).unwrap()).unwrap_err();
        assert!(err2.contains("ERR_PROVE_FAILED"), "unexpected err2: {}", err2);
    }

    #[test]
    fn wasm_c_abi_memory_roundtrip() {
        let (req, _) = sample_prove_request();
        let payload = serde_json::to_vec(&req).unwrap();
        unsafe {
            let ptr = pcash_alloc(payload.len());
            std::ptr::copy_nonoverlapping(payload.as_ptr(), ptr, payload.len());
            let out_len = pcash_prove_spend_tx(ptr, payload.len());
            pcash_free(ptr, payload.len());
            assert!(out_len > 0);
            let out_bytes = std::slice::from_raw_parts(pcash_last_result_ptr(), out_len);
            let resp: SpendProveResponse = serde_json::from_slice(out_bytes).unwrap();

            let tx_bytes = resp.tx_b64.as_bytes();
            let vptr = pcash_alloc(tx_bytes.len());
            std::ptr::copy_nonoverlapping(tx_bytes.as_ptr(), vptr, tx_bytes.len());
            let vlen = pcash_verify_spend_tx(vptr, tx_bytes.len());
            pcash_free(vptr, tx_bytes.len());
            let vbytes = std::slice::from_raw_parts(pcash_last_result_ptr(), vlen);
            let vresp: VerifyTxResponse = serde_json::from_slice(vbytes).unwrap();
            assert!(vresp.valid);
        }
    }
}
