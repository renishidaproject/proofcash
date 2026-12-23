//! Persistent HTTP/1.1 JSON-RPC & P2P Gossip Server for `proofcashd`
//!
//! Runs continuously under systemd on Linux VPS seed/RPC nodes:
//! - Binds JSON-RPC & local P2P relay HTTP endpoints on `--rpc-bind`:`--rpc-port` (default 127.0.0.1:8332)
//! - Binds P2P TCP & UDP discovery/handshake sockets on 0.0.0.0:`--p2p-port` (default 8333)
//! - Enforces 64 KB payload ceiling, CORS, pre-launch Mainnet Genesis lock (Jul 1, 2027),
//!   per-IP miner slot leases, and atomic disk persistence of `StateDatabase`.

use crate::mempool::Mempool;
use crate::miner::PoSWMiner;
use crate::p2p::{
    b64_decode_wire, b64_encode_wire, validate_and_apply_full_block, FullBlockMessage, PeerBook,
    MAX_BLOCKS_PER_SYNC, MAX_PEERS_PER_RESPONSE, PENALTY_INVALID_BLOCK, PENALTY_INVALID_HEADER,
    PENALTY_INVALID_TX, PENALTY_MALFORMED_MSG,
};
use crate::rpc::NodeRpcHandler;
use proofcash_core::block::{BlockHeader, GENESIS_BLOCK_HASH};
use proofcash_core::{
    address_prefix_for_network, validate_and_apply_channel_action_for_network, ChannelAction,
    Transaction,
};
use proofcash_storage::StateDatabase;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const MAX_HTTP_BODY_BYTES: usize = 65_536;
pub const MAX_RAWTX_HTTP_BODY_BYTES: usize = 262_144; // 256 KB strictly for JSON-RPC `sendrawtransaction` (`b64:` 100-bit Plonky3 ZK spend)
pub const MAX_P2P_BACKLOG: usize = 50;
pub const MINER_LEASE_SECS: u64 = 15 * 60;
pub const MAINNET_ACTIVATION_UNIX_SECS: u64 = 1_814_367_600; // Jul 1, 2027 00:00:00 JST (15:00:00 UTC Jun 30 2027)

#[derive(Clone, Debug)]
pub struct DaemonServerConfig {
    pub datadir: PathBuf,
    pub network: String,
    pub rpc_bind: String,
    pub rpc_port: u16,
    pub p2p_port: u16,
    pub seed_mode: bool,
    pub enable_rpc: bool,
    pub seed_peers: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct IpLease {
    pub miner: String,
    pub last_heartbeat_secs: u64,
}

pub struct NodeRuntime {
    pub config: DaemonServerConfig,
    pub db: StateDatabase,
    pub mempool: Mempool,
    pub pending_channel_actions: Vec<ChannelAction>,
    pub miner: PoSWMiner,
    pub p2p_recent: VecDeque<Value>,
    pub seen_p2p_ids: HashSet<String>,
    pub ip_leases: HashMap<String, IpLease>,
    pub peers: HashSet<String>,
    pub peer_book: PeerBook,
    pub state_file: PathBuf,
}

impl NodeRuntime {
    pub fn new(config: DaemonServerConfig, db: StateDatabase) -> Self {
        let state_file = config.datadir.join("state.bin");
        Self {
            config,
            db,
            mempool: Mempool::new(),
            pending_channel_actions: Vec::new(),
            miner: PoSWMiner::default(),
            p2p_recent: VecDeque::with_capacity(MAX_P2P_BACKLOG),
            seen_p2p_ids: HashSet::new(),
            ip_leases: HashMap::new(),
            peers: HashSet::new(),
            peer_book: PeerBook::new(),
            state_file,
        }
    }

    pub fn persist_state(&self) {
        if let Err(err) = self.db.persist(&self.state_file) {
            eprintln!("[proofcashd] Warning: Failed to persist state.bin: {}", err);
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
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
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as usize as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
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

fn is_prelaunch_mainnet(network: &str) -> bool {
    network.eq_ignore_ascii_case("mainnet") && now_unix_secs() < MAINNET_ACTIVATION_UNIX_SECS
}

fn build_http_response(status: u16, status_text: &str, body: &str) -> Vec<u8> {
    let header = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type, X-Lease-Token, X-ProofCash-Signature\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        status,
        status_text,
        body.len()
    );
    let mut out = header.into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

/// Processes a single HTTP method + path + body against shared node runtime state.
pub fn handle_http_request(
    shared: &Arc<Mutex<NodeRuntime>>,
    method: &str,
    path: &str,
    peer_ip: &str,
    body_bytes: &[u8],
) -> Vec<u8> {
    if method.eq_ignore_ascii_case("OPTIONS") {
        return build_http_response(200, "OK", "{}");
    }

    let clean_path = path.split('?').next().unwrap_or(path);
    let max_body = if clean_path == "/" && method.eq_ignore_ascii_case("POST") {
        MAX_RAWTX_HTTP_BODY_BYTES
    } else {
        MAX_HTTP_BODY_BYTES
    };
    if body_bytes.len() > max_body {
        return build_http_response(
            413,
            "Payload Too Large",
            r#"{"error":"ERR_PAYLOAD_TOO_LARGE: Exceeds 64 KB limit"}"#,
        );
    }

    let body_str = String::from_utf8_lossy(body_bytes);

    if clean_path == "/health" && method.eq_ignore_ascii_case("GET") {
        let rt = shared.lock().unwrap();
        let best_hash = format!("0x{}", hex_encode(&rt.db.tip_hash()));
        let payload = json!({
            "status": "online",
            "service": "proofcashd",
            "version": "2.0.0-rc2",
            "network": rt.config.network,
            "height": rt.db.tip_height(),
            "bestblockhash": if rt.db.tip_height() == 0 {
                format!("0x{}", hex_encode(&GENESIS_BLOCK_HASH))
            } else {
                best_hash
            },
            "genesis_activation_timestamp": (MAINNET_ACTIVATION_UNIX_SECS as u128) * 1000,
            "locked_prelaunch": is_prelaunch_mainnet(&rt.config.network),
            "peers_connected": rt.peers.len(),
            "timestamp": now_unix_ms()
        });
        return build_http_response(200, "OK", &payload.to_string());
    }

    if clean_path == "/p2p/recent" && method.eq_ignore_ascii_case("GET") {
        let rt = shared.lock().unwrap();
        let packets: Vec<Value> = rt.p2p_recent.iter().cloned().collect();
        return build_http_response(200, "OK", &json!({ "packets": packets }).to_string());
    }

    if clean_path == "/p2p/broadcast" && method.eq_ignore_ascii_case("POST") {
        let parsed: Value = match serde_json::from_str(&body_str) {
            Ok(v) => v,
            Err(_) => {
                return build_http_response(400, "Bad Request", r#"{"error":"Invalid JSON packet"}"#);
            }
        };

        let mut rt = shared.lock().unwrap();
        if let Some(pkt_net) = parsed.get("network").and_then(|v| v.as_str()) {
            if !pkt_net.eq_ignore_ascii_case(&rt.config.network) {
                return build_http_response(
                    400,
                    "Bad Request",
                    r#"{"error":"ERR_NETWORK_MISMATCH: Packet network does not match daemon network"}"#,
                );
            }
        }

        let dedup_id = parsed
            .get("txid")
            .or_else(|| parsed.get("hash"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("pkt_{}", now_unix_ms()));

        if rt.seen_p2p_ids.insert(dedup_id) {
            if rt.p2p_recent.len() >= MAX_P2P_BACKLOG {
                rt.p2p_recent.pop_back();
            }
            rt.p2p_recent.push_front(parsed);
        }

        return build_http_response(
            200,
            "OK",
            &json!({ "ok": true, "relayed": true, "backlog": rt.p2p_recent.len() }).to_string(),
        );
    }

    if (clean_path == "/api/miner/claim-slot" || clean_path == "/api/miner/release-slot")
        && method.eq_ignore_ascii_case("POST")
    {
        let parsed: Value = serde_json::from_str(&body_str).unwrap_or_else(|_| json!({}));
        let miner_addr = parsed
            .get("miner")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();

        let mut rt = shared.lock().unwrap();
        let now = now_unix_secs();
        rt.ip_leases
            .retain(|_, v| now.saturating_sub(v.last_heartbeat_secs) <= MINER_LEASE_SECS);

        if clean_path.ends_with("release-slot") {
            if let Some(existing) = rt.ip_leases.get(peer_ip) {
                if existing.miner == miner_addr || miner_addr.is_empty() {
                    rt.ip_leases.remove(peer_ip);
                }
            }
            return build_http_response(200, "OK", &json!({ "status": "released", "ip": peer_ip }).to_string());
        }

        if miner_addr.is_empty() {
            return build_http_response(400, "Bad Request", r#"{"allowed":false,"error":"Missing miner address"}"#);
        }

        let expected_prefix = address_prefix_for_network(&rt.config.network);
        if !miner_addr.starts_with(expected_prefix) {
            return build_http_response(
                400,
                "Bad Request",
                &json!({
                    "allowed": false,
                    "error": format!("ERR_INVALID_MINER_ADDRESS: Expected {} prefix", expected_prefix)
                })
                .to_string(),
            );
        }

        if let Some(existing) = rt.ip_leases.get(peer_ip) {
            if existing.miner != miner_addr {
                let remaining = MINER_LEASE_SECS.saturating_sub(now.saturating_sub(existing.last_heartbeat_secs));
                return build_http_response(
                    429,
                    "Too Many Requests",
                    &json!({
                        "allowed": false,
                        "error": "Only 1 active edge miner device is allowed per IP network.",
                        "activeMiner": existing.miner,
                        "cooldownSeconds": remaining
                    })
                    .to_string(),
                );
            }
        }

        rt.ip_leases.insert(
            peer_ip.to_string(),
            IpLease {
                miner: miner_addr,
                last_heartbeat_secs: now,
            },
        );
        return build_http_response(
            200,
            "OK",
            &json!({ "allowed": true, "status": "granted", "ip": peer_ip, "leaseSeconds": MINER_LEASE_SECS }).to_string(),
        );
    }

    // Standard JSON-RPC 2.0 Handler (POST /)
    if clean_path == "/" && method.eq_ignore_ascii_case("POST") {
        let req: Value = match serde_json::from_str(&body_str) {
            Ok(v) => v,
            Err(_) => {
                return build_http_response(
                    400,
                    "Bad Request",
                    r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}"#,
                );
            }
        };

        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let rpc_method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        if body_bytes.len() > MAX_HTTP_BODY_BYTES && rpc_method != "sendrawtransaction" {
            return build_http_response(
                413,
                "Payload Too Large",
                r#"{"error":"ERR_PAYLOAD_TOO_LARGE: Exceeds 64 KB limit"}"#,
            );
        }
        let params = req.get("params").and_then(|v| v.as_array()).cloned().unwrap_or_default();

                let mut rt = shared.lock().unwrap();
                let prelaunch_mainnet = is_prelaunch_mainnet(&rt.config.network);
                let result_val = match rpc_method {
            "ping" => json!("pong"),
            "getblockchaininfo" => {
                let info = NodeRpcHandler::get_blockchain_info(&rt.db, &rt.miner);
                let best_hash = if info.blocks == 0 {
                    format!("0x{}", hex_encode(&GENESIS_BLOCK_HASH))
                } else {
                    format!("0x{}", hex_encode(&rt.db.tip_hash()))
                };
                json!({
                    "network": rt.config.network,
                    "chain": rt.config.network,
                    "height": info.blocks,
                    "blocks": info.blocks,
                    "bestblockhash": best_hash,
                    "state_root": format!("0x{}", info.state_root),
                    "proof_size_kb": info.proof_size_kb,
                    "reservoir_balance": info.reservoir_balance.to_string(),
                    "total_burned": info.total_burned.to_string(),
                    "genesis_activation_timestamp": (MAINNET_ACTIVATION_UNIX_SECS as u128) * 1000,
                    "locked_prelaunch": prelaunch_mainnet,
                    "peers_connected": rt.peers.len()
                })
            }
            "getnetworkinfo" => {
                json!({
                    "network": rt.config.network,
                    "version": "2.0.0-rc2",
                    "peers_connected": rt.peers.len(),
                    "seed_peers": rt.config.seed_peers,
                    "locked_prelaunch": prelaunch_mainnet
                })
            }
            "getpeerinfo" => {
                let peer_list: Vec<Value> = rt.peers.iter().map(|p| json!({ "addr": p })).collect();
                json!(peer_list)
            }
            "getblock" => {
                let hdr_opt = if let Some(h_u64) = params.first().and_then(|v| v.as_u64()) {
                    rt.db.get_header(h_u64).cloned()
                } else if let Some(hash_str) = params.first().and_then(|v| v.as_str()) {
                    hex_decode_32(hash_str).and_then(|h| rt.db.get_header_by_hash(&h).cloned())
                } else {
                    Some(rt.db.headers.last().cloned().unwrap_or_else(BlockHeader::genesis))
                };

                let Some(hdr) = hdr_opt else {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32004, "message": "Block not found" }
                    });
                    return build_http_response(404, "Not Found", &err_resp.to_string());
                };

                let tip = rt.db.tip_height();
                let confirmations = if tip >= hdr.height { tip - hdr.height + 1 } else { 0 };
                let blk_hash = if hdr.height == 0 {
                    hex_encode(&GENESIS_BLOCK_HASH)
                } else {
                    hex_encode(&hdr.block_hash())
                };
                let txs_json: Vec<Value> = rt
                    .db
                    .get_block_txs(hdr.height)
                    .iter()
                    .map(|tx| {
                        json!({
                            "txid": format!("0x{}", hex_encode(&tx.txid())),
                            "fee_pj": tx.public_fee.to_string(),
                            "nullifier_count": tx.nullifiers.len(),
                            "output_count": tx.outputs.len(),
                            "delta_count": tx.commutative_deltas.len()
                        })
                    })
                    .collect();

                json!({
                    "height": hdr.height,
                    "hash": format!("0x{}", blk_hash),
                    "prevblockhash": format!("0x{}", hex_encode(&hdr.prev_block_hash)),
                    "state_root": format!("0x{}", hex_encode(&hdr.state_root)),
                    "nullifier_root": format!("0x{}", hex_encode(&hdr.nullifier_root)),
                    "nonce": hdr.nonce,
                    "timestamp": hdr.timestamp,
                    "reservoir_payout_pj": hdr.reservoir_payout.to_string(),
                    "confirmations": confirmations,
                    "transactions": txs_json
                })
            }
            "getrawmempool" => {
                let ids: Vec<String> = rt
                    .mempool
                    .txids()
                    .into_iter()
                    .map(|txid| format!("0x{}", hex_encode(&txid)))
                    .collect();
                json!(ids)
            }
            "getmmrproof" => {
                let leaf_pos_opt = if let Some(idx_u64) = params.first().and_then(|v| v.as_u64()) {
                    Some(idx_u64 as usize)
                } else if let Some(comm_str) = params.first().and_then(|v| v.as_str()) {
                    let Some(comm) = hex_decode_32(comm_str) else {
                        let err_resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32602, "message": "Invalid 32-byte note commitment hex" }
                        });
                        return build_http_response(400, "Bad Request", &err_resp.to_string());
                    };
                    rt.db.mmr.find_leaf_position(&comm)
                } else {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "Expected leaf_index (u64) or note commitment (0x hex)" }
                    });
                    return build_http_response(400, "Bad Request", &err_resp.to_string());
                };

                let Some(leaf_pos) = leaf_pos_opt else {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32004, "message": "MMR leaf commitment not found" }
                    });
                    return build_http_response(404, "Not Found", &err_resp.to_string());
                };
                let Some((siblings, dirs)) = rt.db.mmr.proof_for_leaf(leaf_pos) else {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32004, "message": "MMR leaf index out of range" }
                    });
                    return build_http_response(404, "Not Found", &err_resp.to_string());
                };
                let leaf_comm = rt.db.mmr.leaf_hash(leaf_pos).unwrap_or([0u8; 32]);
                let path_hex: Vec<String> = siblings
                    .iter()
                    .map(|s| format!("0x{}", hex_encode(s)))
                    .collect();
                json!({
                    "leaf_index": leaf_pos,
                    "leaf_commitment": format!("0x{}", hex_encode(&leaf_comm)),
                    "state_root": format!("0x{}", hex_encode(&rt.db.state_root())),
                    "leaf_count": rt.db.mmr.leaf_count,
                    "block_height": rt.db.tip_height(),
                    "mmr_path": path_hex,
                    "mmr_dirs": dirs
                })
            }
            "getrawtransaction" => {
                let Some(txid) = params.first().and_then(|v| v.as_str()).and_then(hex_decode_32) else {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "Invalid or missing 32-byte txid hex" }
                    });
                    return build_http_response(400, "Bad Request", &err_resp.to_string());
                };

                if let Some(tx) = rt.mempool.get(&txid) {
                    json!({
                        "txid": format!("0x{}", hex_encode(&txid)),
                        "in_mempool": true,
                        "confirmations": 0,
                        "fee_pj": tx.public_fee.to_string(),
                        "nullifier_count": tx.nullifiers.len(),
                        "output_count": tx.outputs.len()
                    })
                } else if let Some((blk_height, tx)) = rt.db.get_transaction(&txid) {
                    let tip = rt.db.tip_height();
                    let confs = if tip >= blk_height { tip - blk_height + 1 } else { 0 };
                    json!({
                        "txid": format!("0x{}", hex_encode(&txid)),
                        "in_mempool": false,
                        "blockheight": blk_height,
                        "confirmations": confs,
                        "fee_pj": tx.public_fee.to_string(),
                        "nullifier_count": tx.nullifiers.len(),
                        "output_count": tx.outputs.len()
                    })
                } else {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32004, "message": "Transaction not found" }
                    });
                    return build_http_response(404, "Not Found", &err_resp.to_string());
                }
            }
            "mineblocks" => {
                if prelaunch_mainnet {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32005, "message": "ERR_PRELAUNCH_SEALED: Mainnet mining locked until Jul 1, 2027" }
                    });
                    return build_http_response(403, "Forbidden", &err_resp.to_string());
                }
                let count = params
                    .first()
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1)
                    .clamp(1, 10) as usize;
                let hashes = {
                    let rt_ref = &mut *rt;
                    let mined = NodeRpcHandler::mine_blocks(&mut rt_ref.miner, &mut rt_ref.db, &mut rt_ref.mempool, count);
                    if !mined.is_empty() && !rt_ref.pending_channel_actions.is_empty() {
                        let actions: Vec<ChannelAction> = rt_ref.pending_channel_actions.drain(..).collect();
                        let net = rt_ref.config.network.clone();
                        for act in actions {
                            let _ = rt_ref.db.apply_channel_action_for_latest_block(&act, &net);
                        }
                    }
                    mined
                };
                rt.persist_state();
                json!({
                    "mined_hashes": hashes,
                    "height": rt.db.tip_height(),
                    "network": rt.config.network
                })
            }
            "pcash_submitChannelAction" => {
                if let Some(first) = params.first() {
                    let parsed = serde_json::from_value::<ChannelAction>(first.clone())
                        .ok()
                        .or_else(|| {
                            first
                                .as_str()
                                .and_then(|s| s.strip_prefix("b64:"))
                                .and_then(b64_decode)
                                .and_then(|raw| bincode::deserialize::<ChannelAction>(&raw).ok())
                        });
                    let Some(action) = parsed else {
                        let err_resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32602, "message": "Invalid ChannelAction encoding" }
                        });
                        return build_http_response(400, "Bad Request", &err_resp.to_string());
                    };
                    // Simulate against committed + already-queued actions at next block height
                    let mut staged = rt.db.channels.clone();
                    let next_h = rt.db.tip_height() + 1;
                    let net = rt.config.network.clone();
                    for queued in &rt.pending_channel_actions {
                        let _ = validate_and_apply_channel_action_for_network(&mut staged, queued, next_h, &net);
                    }
                    match validate_and_apply_channel_action_for_network(&mut staged, &action, next_h, &net) {
                        Ok(res) => {
                            let ch_hex = format!("0x{}", hex_encode(&res.channel_id));
                            rt.pending_channel_actions.push(action);
                            json!({
                                "channel_id": ch_hex,
                                "queued": true,
                                "network": net,
                                "projected_status": res.new_status
                            })
                        }
                        Err(e) => {
                            let err_resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32006, "message": format!("ERR_INVALID_CHANNEL_ACTION: {}", e) }
                            });
                            return build_http_response(400, "Bad Request", &err_resp.to_string());
                        }
                    }
                } else {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "Missing ChannelAction parameter" }
                    });
                    return build_http_response(400, "Bad Request", &err_resp.to_string());
                }
            }
            "pcash_getChannel" => {
                let Some(ch_hex) = params.first().and_then(|v| v.as_str()) else {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "Missing 32-byte channel_id hex" }
                    });
                    return build_http_response(400, "Bad Request", &err_resp.to_string());
                };
                let Some(ch_id) = hex_decode_32(ch_hex) else {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "Invalid 32-byte channel_id hex" }
                    });
                    return build_http_response(400, "Bad Request", &err_resp.to_string());
                };
                if let Some(state) = rt.db.get_channel(&ch_id) {
                    json!({
                        "channel_id": format!("0x{}", hex_encode(&ch_id)),
                        "deposit_pj": state.deposit_pj.to_string(),
                        "dispute_window_blocks": state.dispute_window_blocks,
                        "opened_height": state.opened_height,
                        "expiry_height": state.expiry_height,
                        "status": state.status
                    })
                } else {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32004, "message": "Channel not found" }
                    });
                    return build_http_response(404, "Not Found", &err_resp.to_string());
                }
            }
            "pcash_getNetworkSecurityStatus" => {
                let mut sec = NodeRpcHandler::get_network_security_status(&rt.db, &rt.miner);
                sec.chain = rt.config.network.clone();
                serde_json::to_value(sec).unwrap_or(Value::Null)
            }
            "pcash_getConfirmations" => {
                let tx_hash = params.first().and_then(|v| v.as_str()).unwrap_or("0x00");
                let tx_height = params.get(1).and_then(|v| v.as_u64()).unwrap_or(0);
                let conf = NodeRpcHandler::get_confirmations(&rt.db, tx_hash, tx_height);
                serde_json::to_value(conf).unwrap_or(Value::Null)
            }
            "getaddressbalance" => {
                let addr = params.first().and_then(|v| v.as_str()).unwrap_or("").trim();
                if prelaunch_mainnet {
                    json!({
                        "address": addr,
                        "balance_pJ": "0",
                        "network": rt.config.network,
                        "locked_prelaunch": true
                    })
                } else {
                    // Shielded eUTXO notes remain client-decrypted unless tracked by explicit view-key;
                    // omit balance_pJ so light wallets do not overwrite local shielded state.
                    json!({
                        "address": addr,
                        "network": rt.config.network,
                        "shielded": true
                    })
                }
            }
            "sendrawtransaction" => {
                if let Some(first) = params.first() {
                    let parsed_tx = serde_json::from_value::<Transaction>(first.clone())
                        .ok()
                        .or_else(|| {
                            first
                                .as_str()
                                .and_then(|s| s.strip_prefix("b64:"))
                                .and_then(b64_decode)
                                .and_then(|raw| bincode::deserialize::<Transaction>(&raw).ok())
                        });
                    if let Some(tx_struct) = parsed_tx {
                        let mem_res = {
                            let rt_ref = &mut *rt;
                            NodeRpcHandler::send_raw_transaction(&mut rt_ref.mempool, &rt_ref.db, tx_struct)
                        };
                        match mem_res {
                            Ok(txid) => json!(format!("0x{}", txid)),
                            Err(e) => {
                                let err_resp = json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": { "code": -32000, "message": e }
                                });
                                return build_http_response(400, "Bad Request", &err_resp.to_string());
                            }
                        }
                    } else {
                        // Browser canonical shielded packet submission
                        let expected_prefix = address_prefix_for_network(&rt.config.network);
                        let recipient = first.get("recipient").and_then(|v| v.as_str()).unwrap_or("");
                        if !recipient.trim().starts_with(expected_prefix) {
                            let err_resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {
                                    "code": -32602,
                                    "message": format!("Recipient prefix mismatch for network {}", rt.config.network)
                                }
                            });
                            return build_http_response(400, "Bad Request", &err_resp.to_string());
                        }
                        let txid = first
                            .get("txid")
                            .and_then(|v| v.as_str())
                            .unwrap_or("0xaccepted")
                            .to_string();
                        if rt.seen_p2p_ids.insert(txid.clone()) {
                            if rt.p2p_recent.len() >= MAX_P2P_BACKLOG {
                                rt.p2p_recent.pop_back();
                            }
                            rt.p2p_recent.push_front(first.clone());
                        }
                        json!({
                            "txid": txid,
                            "accepted": false,
                            "relayed": true,
                            "status": "relayed_unvalidated",
                            "network": rt.config.network
                        })
                    }
                } else {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "Missing transaction parameter" }
                    });
                    return build_http_response(400, "Bad Request", &err_resp.to_string());
                }
            }
            _ => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": format!("Method not found: {}", rpc_method) }
                });
                return build_http_response(404, "Not Found", &err_resp.to_string());
            }
        };

        let ok_resp = json!({ "jsonrpc": "2.0", "id": id, "result": result_val });
        return build_http_response(200, "OK", &ok_resp.to_string());
    }

    build_http_response(404, "Not Found", r#"{"error":"Endpoint not found"}"#)
}

fn handle_http_connection(mut stream: TcpStream, shared: Arc<Mutex<NodeRuntime>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let peer_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "127.0.0.1".to_string());

    let Ok(stream_clone) = stream.try_clone() else { return; };
    let mut reader = BufReader::new(stream_clone);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }

    let clean_conn_path = path.split('?').next().unwrap_or(&path);
    let conn_max_body = if clean_conn_path == "/" && method.eq_ignore_ascii_case("POST") {
        MAX_RAWTX_HTTP_BODY_BYTES
    } else {
        MAX_HTTP_BODY_BYTES
    };
    if content_length > conn_max_body {
        let resp = build_http_response(
            413,
            "Payload Too Large",
            r#"{"error":"ERR_PAYLOAD_TOO_LARGE: Exceeds 64 KB limit"}"#,
        );
        let _ = stream.write_all(&resp);
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body).is_err() {
        return;
    }

    let resp = handle_http_request(&shared, &method, &path, &peer_ip, &body);
    let _ = stream.write_all(&resp);
    let _ = stream.shutdown(Shutdown::Both);
}

pub fn handle_p2p_connection(mut sock: TcpStream, shared: Arc<Mutex<NodeRuntime>>) {
    let _ = sock.set_read_timeout(Some(Duration::from_millis(600)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(3)));
    let peer = sock
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let now_secs = now_unix_secs();

    // Immediately reject temporarily banned peers before parsing inbound payloads
    {
        let mut rt = shared.lock().unwrap();
        if rt.peer_book.is_banned(&peer, now_secs) {
            let banned = json!({ "type": "PROOFCASH_BANNED", "reason": "misbehavior_ban" });
            let _ = sock.write_all(banned.to_string().as_bytes());
            let _ = sock.write_all(b"\n");
            let _ = sock.shutdown(Shutdown::Both);
            return;
        }
    }

    let mut inbound_line = String::new();
    if let Ok(sock_clone) = sock.try_clone() {
        // Allow up to 512 KB framed line for full JSON/b64 STARK blocks & transactions
        let mut reader = BufReader::new(sock_clone).take((MAX_HTTP_BODY_BYTES * 8) as u64);
        let _ = reader.read_line(&mut inbound_line);
    }

    let reply = if !inbound_line.trim().is_empty() {
        if let Ok(msg) = serde_json::from_str::<Value>(inbound_line.trim()) {
            let msg_type = msg.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let mut rt = shared.lock().unwrap();
            rt.peers.insert(peer.clone());
            rt.peer_book.record_peer(&peer, now_secs);
            match msg_type {
                "PROOFCASH_GET_HEADERS" => {
                    let from_h = msg.get("from_height").and_then(|v| v.as_u64()).unwrap_or(0);
                    let headers: Vec<BlockHeader> = rt
                        .db
                        .headers
                        .iter()
                        .filter(|h| h.height > from_h)
                        .take(64)
                        .cloned()
                        .collect();
                    json!({
                        "type": "PROOFCASH_HEADERS",
                        "network": rt.config.network,
                        "headers": headers
                    })
                }
                "PROOFCASH_GET_BLOCKS" => {
                    let from_h = msg.get("from_height").and_then(|v| v.as_u64()).unwrap_or(0);
                    let blocks: Vec<FullBlockMessage> = rt
                        .db
                        .headers
                        .iter()
                        .filter(|h| h.height > from_h)
                        .take(MAX_BLOCKS_PER_SYNC)
                        .map(|h| FullBlockMessage {
                            header: h.clone(),
                            transactions: rt.db.get_block_txs(h.height).to_vec(),
                            coinbase_miner: rt.db.get_block_miner(h.height),
                        })
                        .collect();
                    json!({
                        "type": "PROOFCASH_BLOCKS",
                        "network": rt.config.network,
                        "blocks": blocks
                    })
                }
                "PROOFCASH_BLOCK" => {
                    let net_ok = msg
                        .get("network")
                        .and_then(|v| v.as_str())
                        .map(|n| n.eq_ignore_ascii_case(&rt.config.network))
                        .unwrap_or(false);
                    if !net_ok {
                        json!({ "type": "PROOFCASH_BLOCK_ACK", "accepted": false, "error": "network_mismatch" })
                    } else if let Some(block_val) = msg.get("block") {
                        match serde_json::from_value::<FullBlockMessage>(block_val.clone()) {
                            Ok(blk) => {
                                let rt_ref = &mut *rt;
                                match validate_and_apply_full_block(&mut rt_ref.db, &blk, now_secs) {
                                    Ok(()) => {
                                        rt_ref.persist_state();
                                        json!({
                                            "type": "PROOFCASH_BLOCK_ACK",
                                            "accepted": true,
                                            "height": rt_ref.db.tip_height()
                                        })
                                    }
                                    Err(err) => {
                                        let banned = rt_ref.peer_book.penalize(&peer, PENALTY_INVALID_BLOCK, now_secs);
                                        json!({
                                            "type": "PROOFCASH_BLOCK_ACK",
                                            "accepted": false,
                                            "error": err,
                                            "banned": banned
                                        })
                                    }
                                }
                            }
                            Err(_) => {
                                let banned = rt.peer_book.penalize(&peer, PENALTY_MALFORMED_MSG, now_secs);
                                json!({ "type": "PROOFCASH_BLOCK_ACK", "accepted": false, "error": "malformed_block", "banned": banned })
                            }
                        }
                    } else {
                        let banned = rt.peer_book.penalize(&peer, PENALTY_MALFORMED_MSG, now_secs);
                        json!({ "type": "PROOFCASH_BLOCK_ACK", "accepted": false, "error": "missing_block", "banned": banned })
                    }
                }
                "PROOFCASH_TX_RAW" => {
                    let net_ok = msg
                        .get("network")
                        .and_then(|v| v.as_str())
                        .map(|n| n.eq_ignore_ascii_case(&rt.config.network))
                        .unwrap_or(false);
                    if !net_ok {
                        json!({ "type": "PROOFCASH_TX_RAW_ACK", "accepted": false, "error": "network_mismatch" })
                    } else {
                        let decoded_tx = msg
                            .get("tx_b64")
                            .and_then(|v| v.as_str())
                            .and_then(b64_decode_wire)
                            .and_then(|raw| bincode::deserialize::<Transaction>(&raw).ok());
                        match decoded_tx {
                            Some(tx) => {
                                let rt_ref = &mut *rt;
                                match rt_ref.mempool.insert(tx, &rt_ref.db) {
                                    Ok(txid) => json!({
                                        "type": "PROOFCASH_TX_RAW_ACK",
                                        "accepted": true,
                                        "txid": format!("0x{}", hex_encode(&txid))
                                    }),
                                    Err(err) => {
                                        let banned = rt_ref.peer_book.penalize(&peer, PENALTY_INVALID_TX, now_secs);
                                        json!({
                                            "type": "PROOFCASH_TX_RAW_ACK",
                                            "accepted": false,
                                            "error": err,
                                            "banned": banned
                                        })
                                    }
                                }
                            }
                            None => {
                                let banned = rt.peer_book.penalize(&peer, PENALTY_MALFORMED_MSG, now_secs);
                                json!({ "type": "PROOFCASH_TX_RAW_ACK", "accepted": false, "error": "malformed_tx_b64", "banned": banned })
                            }
                        }
                    }
                }
                "PROOFCASH_GET_PEERS" => {
                    let peers = rt.peer_book.sample_peers(MAX_PEERS_PER_RESPONSE, now_secs);
                    json!({
                        "type": "PROOFCASH_PEERS",
                        "network": rt.config.network,
                        "peers": peers
                    })
                }
                "PROOFCASH_TX" => {
                    let mut accepted = false;
                    if let Some(pkt) = msg.get("packet") {
                        let net_ok = pkt
                            .get("network")
                            .and_then(|v| v.as_str())
                            .map(|n| n.eq_ignore_ascii_case(&rt.config.network))
                            .unwrap_or(false);
                        let expected_prefix = address_prefix_for_network(&rt.config.network);
                        let recip_ok = pkt
                            .get("recipient")
                            .and_then(|v| v.as_str())
                            .map(|r| r.trim().starts_with(expected_prefix))
                            .unwrap_or(false);
                        if net_ok && recip_ok {
                            if let Some(txid) = pkt.get("txid").and_then(|v| v.as_str()) {
                                if rt.seen_p2p_ids.insert(txid.to_string()) {
                                    if rt.p2p_recent.len() >= MAX_P2P_BACKLOG {
                                        rt.p2p_recent.pop_back();
                                    }
                                    rt.p2p_recent.push_front(pkt.clone());
                                }
                                accepted = true;
                            }
                        }
                    }
                    json!({
                        "type": "PROOFCASH_TX_ACK",
                        "accepted": false,
                        "relayed": accepted,
                        "status": "relayed_unvalidated"
                    })
                }
                _ => json!({
                    "type": "PROOFCASH_HELLO",
                    "version": "2.0.0-rc2",
                    "network": rt.config.network,
                    "height": rt.db.tip_height(),
                    "bestblockhash": format!("0x{}", hex_encode(&rt.db.tip_hash()))
                }),
            }
        } else {
            let mut rt = shared.lock().unwrap();
            let banned = rt.peer_book.penalize(&peer, PENALTY_MALFORMED_MSG, now_secs);
            json!({ "type": "PROOFCASH_ERROR", "error": "invalid_json", "banned": banned })
        }
    } else {
        let mut rt = shared.lock().unwrap();
        rt.peers.insert(peer.clone());
        rt.peer_book.record_peer(&peer, now_secs);
        json!({
            "type": "PROOFCASH_HELLO",
            "version": "2.0.0-rc2",
            "network": rt.config.network,
            "height": rt.db.tip_height(),
            "bestblockhash": format!("0x{}", hex_encode(&rt.db.tip_hash()))
        })
    };

    let _ = sock.write_all(reply.to_string().as_bytes());
    let _ = sock.write_all(b"\n");
    let _ = sock.shutdown(Shutdown::Both);
}

/// Connects to a peer's P2P TCP port, fetches headers above local tip, validates linkage, and commits them.
pub fn sync_headers_from_peer(shared: &Arc<Mutex<NodeRuntime>>, peer_addr: &str) -> usize {
    let (local_height, expected_network) = {
        let rt = shared.lock().unwrap();
        (rt.db.tip_height(), rt.config.network.clone())
    };
    let Ok(mut stream) = TcpStream::connect(peer_addr) else {
        return 0;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let req = json!({
        "type": "PROOFCASH_GET_HEADERS",
        "from_height": local_height
    });
    if stream.write_all(format!("{}\n", req).as_bytes()).is_err() {
        return 0;
    }

    let mut resp_line = String::new();
    let mut reader = BufReader::new(stream).take((MAX_HTTP_BODY_BYTES * 8) as u64);
    if reader.read_line(&mut resp_line).unwrap_or(0) == 0 {
        return 0;
    }

    let Ok(parsed) = serde_json::from_str::<Value>(resp_line.trim()) else {
        return 0;
    };
    let peer_net = parsed.get("network").and_then(|v| v.as_str()).unwrap_or("");
    if !peer_net.eq_ignore_ascii_case(&expected_network) {
        return 0;
    }
    let Some(hdr_vals) = parsed.get("headers") else {
        return 0;
    };
    let Ok(headers) = serde_json::from_value::<Vec<BlockHeader>>(hdr_vals.clone()) else {
        return 0;
    };

    let mut added = 0usize;
    let mut rt = shared.lock().unwrap();
    rt.peers.insert(peer_addr.to_string());
    for hdr in headers {
        let expected_h = rt.db.tip_height() + 1;
        let prev_hash = rt.db.tip_hash();
        let prev_hdr = rt.db.headers.last().cloned().unwrap_or_else(BlockHeader::genesis);
        let now_secs = now_unix_secs();
        if hdr.height != expected_h
            || hdr.prev_block_hash != prev_hash
            || !PoSWMiner::verify_header_recursive_proof(&prev_hdr, &hdr)
        {
            rt.peer_book.penalize(peer_addr, PENALTY_INVALID_HEADER, now_secs);
            break;
        }
        if rt.db.commit_validated_block(hdr, &[], &[], now_secs).is_ok() {
            added += 1;
        } else {
            rt.peer_book.penalize(peer_addr, PENALTY_INVALID_HEADER, now_secs);
            break;
        }
    }
    if added > 0 {
        rt.persist_state();
    }
    added
}

/// Broadcasts a real binary `Transaction` (`b64:`-framed) to a peer's P2P TCP socket (`PROOFCASH_TX_RAW`).
pub fn broadcast_raw_tx_to_peer(peer_addr: &str, network: &str, tx: &Transaction) -> Result<bool, &'static str> {
    let encoded = bincode::serialize(tx).map_err(|_| "serialize_failed")?;
    let tx_b64 = b64_encode_wire(&encoded);
    let mut stream = TcpStream::connect(peer_addr).map_err(|_| "connect_failed")?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let msg = json!({
        "type": "PROOFCASH_TX_RAW",
        "network": network,
        "tx_b64": tx_b64
    });
    stream
        .write_all(format!("{}\n", msg).as_bytes())
        .map_err(|_| "write_failed")?;
    let mut line = String::new();
    let mut reader = BufReader::new(stream).take(MAX_HTTP_BODY_BYTES as u64);
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return Err("empty_reply");
    }
    let parsed: Value = serde_json::from_str(line.trim()).map_err(|_| "bad_reply")?;
    Ok(parsed.get("accepted").and_then(|v| v.as_bool()).unwrap_or(false))
}

/// Connects to a peer, fetches full blocks (`PROOFCASH_GET_BLOCKS`), validates every header and
/// transaction STARK proof, penalizing/banning peers that serve invalid blocks.
pub fn sync_blocks_from_peer(shared: &Arc<Mutex<NodeRuntime>>, peer_addr: &str) -> usize {
    let now_secs = now_unix_secs();
    let (local_height, expected_network) = {
        let mut rt = shared.lock().unwrap();
        if rt.peer_book.is_banned(peer_addr, now_secs) {
            return 0;
        }
        (rt.db.tip_height(), rt.config.network.clone())
    };
    let Ok(mut stream) = TcpStream::connect(peer_addr) else {
        return 0;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let req = json!({
        "type": "PROOFCASH_GET_BLOCKS",
        "from_height": local_height
    });
    if stream.write_all(format!("{}\n", req).as_bytes()).is_err() {
        return 0;
    }
    let mut resp_line = String::new();
    let mut reader = BufReader::new(stream).take((MAX_HTTP_BODY_BYTES * 16) as u64);
    if reader.read_line(&mut resp_line).unwrap_or(0) == 0 {
        return 0;
    }
    let Ok(parsed) = serde_json::from_str::<Value>(resp_line.trim()) else {
        return 0;
    };
    let peer_net = parsed.get("network").and_then(|v| v.as_str()).unwrap_or("");
    if !peer_net.eq_ignore_ascii_case(&expected_network) {
        return 0;
    }
    let Some(blocks_val) = parsed.get("blocks") else {
        return 0;
    };
    let Ok(blocks) = serde_json::from_value::<Vec<FullBlockMessage>>(blocks_val.clone()) else {
        shared.lock().unwrap().peer_book.penalize(peer_addr, PENALTY_MALFORMED_MSG, now_secs);
        return 0;
    };
    let mut added = 0usize;
    let mut rt = shared.lock().unwrap();
    rt.peer_book.record_peer(peer_addr, now_secs);
    for blk in blocks {
        let rt_ref = &mut *rt;
        if validate_and_apply_full_block(&mut rt_ref.db, &blk, now_secs).is_ok() {
            added += 1;
        } else {
            rt_ref.peer_book.penalize(peer_addr, PENALTY_INVALID_BLOCK, now_secs);
            break;
        }
    }
    if added > 0 {
        rt.persist_state();
    }
    added
}

/// Discovers active peers from a connected node (`PROOFCASH_GET_PEERS`), respecting `MAX_PEERS` and network domain.
pub fn discover_peers_from_peer(shared: &Arc<Mutex<NodeRuntime>>, peer_addr: &str) -> usize {
    let now_secs = now_unix_secs();
    let expected_network = {
        let mut rt = shared.lock().unwrap();
        if rt.peer_book.is_banned(peer_addr, now_secs) {
            return 0;
        }
        rt.config.network.clone()
    };
    let Ok(mut stream) = TcpStream::connect(peer_addr) else {
        return 0;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    if stream.write_all(b"{\"type\":\"PROOFCASH_GET_PEERS\"}\n").is_err() {
        return 0;
    }
    let mut resp_line = String::new();
    let mut reader = BufReader::new(stream).take(MAX_HTTP_BODY_BYTES as u64);
    if reader.read_line(&mut resp_line).unwrap_or(0) == 0 {
        return 0;
    }
    let Ok(parsed) = serde_json::from_str::<Value>(resp_line.trim()) else {
        return 0;
    };
    let peer_net = parsed.get("network").and_then(|v| v.as_str()).unwrap_or("");
    if !peer_net.eq_ignore_ascii_case(&expected_network) {
        return 0;
    }
    let Some(list) = parsed.get("peers").and_then(|v| v.as_array()) else {
        return 0;
    };
    let mut added = 0usize;
    let mut rt = shared.lock().unwrap();
    for item in list {
        if let Some(addr) = item.as_str() {
            if !rt.peer_book.known_peers.contains(addr) && rt.peer_book.record_peer(addr, now_secs) {
                added += 1;
            }
        }
    }
    added
}

fn spawn_p2p_listeners(p2p_port: u16, shared: Arc<Mutex<NodeRuntime>>) {
    let bind_addr = format!("0.0.0.0:{}", p2p_port);

    // TCP P2P Gossip & Header Sync Socket (Port 8333)
    match TcpListener::bind(&bind_addr) {
        Ok(listener) => {
            println!("-> [P2P] TCP Gossip Mesh listening on {}", bind_addr);
            let shared_tcp = Arc::clone(&shared);
            thread::spawn(move || {
                for stream_res in listener.incoming() {
                    if let Ok(sock) = stream_res {
                        let shared_conn = Arc::clone(&shared_tcp);
                        thread::spawn(move || handle_p2p_connection(sock, shared_conn));
                    }
                }
            });
        }
        Err(err) => {
            eprintln!("[proofcashd] Warning: Unable to bind P2P TCP port {}: {}", bind_addr, err);
        }
    }

    // UDP P2P Discovery Responder (Port 8333)
    match UdpSocket::bind(&bind_addr) {
        Ok(udp) => {
            println!("-> [P2P] UDP Peer Discovery listening on {}", bind_addr);
            let shared_udp = Arc::clone(&shared);
            thread::spawn(move || {
                let mut buf = [0u8; 1024];
                loop {
                    if let Ok((len, src)) = udp.recv_from(&mut buf) {
                        let msg = String::from_utf8_lossy(&buf[..len]);
                        if msg.contains("PROOFCASH_DISCOVER") {
                            let reply = {
                                let mut rt = shared_udp.lock().unwrap();
                                rt.peers.insert(src.ip().to_string());
                                json!({
                                    "type": "PROOFCASH_PEER_PONG",
                                    "network": rt.config.network,
                                    "height": rt.db.tip_height()
                                })
                                .to_string()
                            };
                            let _ = udp.send_to(reply.as_bytes(), src);
                        }
                    }
                }
            });
        }
        Err(err) => {
            eprintln!("[proofcashd] Warning: Unable to bind P2P UDP port {}: {}", bind_addr, err);
        }
    }
}

/// Runs the persistent `proofcashd` node daemon (blocking main thread under systemd).
pub fn run_daemon(config: DaemonServerConfig, db: StateDatabase) {
    let shared = Arc::new(Mutex::new(NodeRuntime::new(config.clone(), db)));
    shared.lock().unwrap().persist_state();

    if config.seed_mode || config.p2p_port > 0 {
        spawn_p2p_listeners(config.p2p_port, Arc::clone(&shared));
    }

    // Background periodic checkpoint & seed-peer header sync thread
    let shared_ckpt = Arc::clone(&shared);
    thread::spawn(move || loop {
        let peers = {
            let rt = shared_ckpt.lock().unwrap();
            rt.config.seed_peers.clone()
        };
        for peer in peers {
            let _ = sync_headers_from_peer(&shared_ckpt, &peer);
        }
        thread::sleep(Duration::from_secs(30));
        let rt = shared_ckpt.lock().unwrap();
        rt.persist_state();
    });

    if config.enable_rpc {
        let rpc_addr = format!("{}:{}", config.rpc_bind, config.rpc_port);
        let listener = match TcpListener::bind(&rpc_addr) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[proofcashd] Fatal: Failed to bind JSON-RPC on {}: {}", rpc_addr, e);
                return;
            }
        };
        println!("-> [RPC] HTTP/JSON-RPC listener active on http://{}/", rpc_addr);
        println!("✓ Node daemon is running persistently. Press Ctrl+C or stop systemd service to exit.");

        for stream_res in listener.incoming() {
            if let Ok(stream) = stream_res {
                let shared_conn = Arc::clone(&shared);
                thread::spawn(move || handle_http_connection(stream, shared_conn));
            }
        }
    } else {
        println!("-> [RPC] Seed-only node active (HTTP RPC disabled).");
        println!("✓ Seed daemon is running persistently on P2P port {}.", config.p2p_port);
        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_shared(network: &str) -> Arc<Mutex<NodeRuntime>> {
        let cfg = DaemonServerConfig {
            datadir: std::env::temp_dir().join(format!("proofcash_srv_test_{}", std::process::id())),
            network: network.to_string(),
            rpc_bind: "127.0.0.1".to_string(),
            rpc_port: 0,
            p2p_port: 0,
            seed_mode: false,
            enable_rpc: true,
            seed_peers: vec![],
        };
        Arc::new(Mutex::new(NodeRuntime::new(cfg, StateDatabase::new())))
    }

    #[test]
    fn test_rpc_getblockchaininfo_and_ping() {
        let shared = test_shared("mainnet");
        let ping_raw = handle_http_request(
            &shared,
            "POST",
            "/",
            "127.0.0.1",
            br#"{"jsonrpc":"2.0","id":99,"method":"ping","params":[]}"#,
        );
        let ping_str = String::from_utf8_lossy(&ping_raw);
        assert!(ping_str.contains("200 OK"));
        assert!(ping_str.contains("pong"));

        let info_raw = handle_http_request(
            &shared,
            "POST",
            "/",
            "127.0.0.1",
            br#"{"jsonrpc":"2.0","id":1,"method":"getblockchaininfo","params":[]}"#,
        );
        let info_str = String::from_utf8_lossy(&info_raw);
        assert!(info_str.contains("1814367600000"));
        assert!(info_str.contains(r#""height":0"#));
    }

    #[test]
    fn test_http_payload_cap_and_miner_slot() {
        let shared = test_shared("mainnet");
        let oversized = vec![b'a'; MAX_HTTP_BODY_BYTES + 1];
        let err_raw = handle_http_request(&shared, "POST", "/p2p/broadcast", "127.0.0.1", &oversized);
        assert!(String::from_utf8_lossy(&err_raw).contains("413 Payload Too Large"));

        // Reject Testnet address on Mainnet daemon
        let bad_slot = handle_http_request(
            &shared,
            "POST",
            "/api/miner/claim-slot",
            "1.2.3.4",
            br#"{"miner":"tpc1q1234567890abcdef"}"#,
        );
        assert!(String::from_utf8_lossy(&bad_slot).contains("400 Bad Request"));
    }

    #[test]
    fn test_rpc_block_mempool_rawtx_and_peer_header_sync() {
        use proofcash_circuits::{ShieldedSpendAir, SpendPublicInputs, SpendWitness};
        use proofcash_crypto::{goldilocks_hash, GoldilocksField};

        let shared = test_shared("testnet");

        // Fund a real shielded note commitment in the MMR at height 1 so spend proof anchors cleanly
        let sk = [0x77u8; 32];
        let blinding_r = [0x12u8; 32];
        let input_value = 1000u64;
        let leaf = ShieldedSpendAir::compute_note_commitment(input_value, &blinding_r);
        let (state_root, mmr_path, mmr_dirs) = {
            let mut rt = shared.lock().unwrap();
            let fund_hdr = BlockHeader {
                height: 1,
                prev_block_hash: rt.db.tip_hash(),
                state_root: [0u8; 32],
                nullifier_root: [0u8; 32],
                recursive_proof: vec![],
                target: [0xFF; 32],
                nonce: 0,
                timestamp: rt.db.headers[0].timestamp + 600,
                reservoir_payout: 0,
            };
            rt.db.commit_block(fund_hdr, &[leaf], &[]);
            let root = rt.db.state_root();
            let (p, d) = rt.db.mmr.proof_for_leaf(0).unwrap();
            (root, p, d)
        };

        // Verify getmmrproof returns valid MMR inclusion path by both index and commitment hex
        let leaf_hex = format!("0x{}", hex_encode(&leaf));
        let mmr_by_idx = String::from_utf8_lossy(&handle_http_request(
            &shared, "POST", "/", "127.0.0.1", br#"{"jsonrpc":"2.0","id":11,"method":"getmmrproof","params":[0]}"#,
        )).into_owned();
        assert!(mmr_by_idx.contains(&leaf_hex), "mmr_by_idx was: {}", mmr_by_idx);
        assert!(mmr_by_idx.contains(&format!("0x{}", hex_encode(&state_root))));
        let mmr_by_comm_req = json!({ "jsonrpc": "2.0", "id": 12, "method": "getmmrproof", "params": [leaf_hex] });
        let mmr_by_comm = String::from_utf8_lossy(&handle_http_request(
            &shared, "POST", "/", "127.0.0.1", mmr_by_comm_req.to_string().as_bytes(),
        )).into_owned();
        assert!(mmr_by_comm.contains(r#""leaf_index":0"#));
        let mmr_missing = String::from_utf8_lossy(&handle_http_request(
            &shared, "POST", "/", "127.0.0.1", br#"{"jsonrpc":"2.0","id":13,"method":"getmmrproof","params":[99]}"#,
        )).into_owned();
        assert!(mmr_missing.contains("404 Not Found"));

        // Construct a real MMR-bound DEEP-FRI ZkTransactionProof and submit via JSON-RPC
        let mut idx_bytes = [0u8; 32];
        idx_bytes[0..8].copy_from_slice(&0u64.to_le_bytes());
        let nullifier = goldilocks_hash(&sk, &idx_bytes);
        let witness = SpendWitness {
            secret_key: sk,
            leaf_index: 0,
            input_value,
            blinding_r,
            mmr_path,
            mmr_dirs,
            output_limbs: vec![[
                GoldilocksField::new(900),
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
                GoldilocksField::ZERO,
            ]],
        };
        let public = SpendPublicInputs {
            nullifier,
            state_root,
            output_values: vec![900],
            public_fee: 100,
            net_delta: 0,
        };
        let zk = ShieldedSpendAir::prove_transaction(&witness, &public).unwrap();
        let tx = Transaction {
            nullifiers: vec![nullifier],
            outputs: vec![],
            commutative_deltas: vec![],
            public_fee: 100,
            zk_proof: bincode::serialize(&zk).unwrap(),
        };
        let txid_hex = format!("0x{}", hex_encode(&tx.txid()));
        let tx_b64 = format!("b64:{}", b64_encode(&bincode::serialize(&tx).unwrap()));
        let send_req = json!({ "jsonrpc": "2.0", "id": 1, "method": "sendrawtransaction", "params": [tx_b64] });
        let send_resp = String::from_utf8_lossy(&handle_http_request(&shared, "POST", "/", "127.0.0.1", send_req.to_string().as_bytes())).into_owned();
        assert!(send_resp.contains(&txid_hex), "send_resp was: {}", send_resp);

        // Verify getrawmempool shows the pending tx
        let mp_resp = String::from_utf8_lossy(&handle_http_request(
            &shared, "POST", "/", "127.0.0.1", br#"{"jsonrpc":"2.0","id":2,"method":"getrawmempool","params":[]}"#,
        )).into_owned();
        assert!(mp_resp.contains(&txid_hex));

        // Verify browser JSON fallback honestly reports relayed_unvalidated (never accepted: true)
        let fallback_req = json!({
            "jsonrpc": "2.0", "id": 9, "method": "sendrawtransaction",
            "params": [{ "txid": "0xfb1", "recipient": "tpc1q1234567890abcdef" }]
        });
        let fb_resp = String::from_utf8_lossy(&handle_http_request(&shared, "POST", "/", "127.0.0.1", fallback_req.to_string().as_bytes())).into_owned();
        assert!(fb_resp.contains(r#""accepted":false"#));
        assert!(fb_resp.contains(r#""status":"relayed_unvalidated""#));

        // Verify pcash_getNetworkSecurityStatus returns null for unmeasured telemetry
        let sec_resp = String::from_utf8_lossy(&handle_http_request(
            &shared, "POST", "/", "127.0.0.1", br#"{"jsonrpc":"2.0","id":10,"method":"pcash_getNetworkSecurityStatus","params":[]}"#,
        )).into_owned();
        assert!(sec_resp.contains(r#""estimated_network_hashrate_th":null"#));
        assert!(sec_resp.contains(r#""orphan_rate_24h":null"#));
        assert!(sec_resp.contains(r#""longest_reorg_7d":null"#));

        // Mine block #2 with easy deterministic target for fast unit test verification of getblock/getrawtransaction
        {
            let mut rt_ref = shared.lock().unwrap();
            let txs = rt_ref.mempool.drain_batch(500);
            let rt_mut = &mut *rt_ref;
            rt_mut.miner.mine_block(&mut rt_mut.db, &txs, [0xFF; 32]);
        }

        let blk_resp = String::from_utf8_lossy(&handle_http_request(
            &shared, "POST", "/", "127.0.0.1", br#"{"jsonrpc":"2.0","id":4,"method":"getblock","params":[2]}"#,
        )).into_owned();
        assert!(blk_resp.contains(&txid_hex));
        assert!(blk_resp.contains(r#""confirmations":1"#));

        let rawtx_req = json!({ "jsonrpc": "2.0", "id": 5, "method": "getrawtransaction", "params": [txid_hex] });
        let rawtx_resp = String::from_utf8_lossy(&handle_http_request(&shared, "POST", "/", "127.0.0.1", rawtx_req.to_string().as_bytes())).into_owned();
        assert!(rawtx_resp.contains(r#""in_mempool":false"#));
        assert!(rawtx_resp.contains(r#""blockheight":2"#));

        // Test live TCP header sync rejects peer serving easy-target block #1 (consensus PoSW enforcement!)
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_addr = listener.local_addr().unwrap().to_string();
        let peer_a = Arc::clone(&shared);
        thread::spawn(move || {
            if let Ok((sock, _)) = listener.accept() {
                handle_p2p_connection(sock, peer_a);
            }
        });
        let peer_b = test_shared("testnet");
        let synced = sync_headers_from_peer(&peer_b, &peer_addr);
        assert_eq!(synced, 0, "Peer serving unworked [0xFF; 32] block MUST be rejected by consensus sync");
        assert_eq!(peer_b.lock().unwrap().db.tip_height(), 0);
    }

    #[test]
    fn test_rpc_channel_lifecycle_and_rejections() {
        use proofcash_core::{
            treasury::chain_id_for_network, ChannelClose, ChannelOpen,
            DEFAULT_CHANNEL_DISPUTE_BLOCKS,
        };
        use proofcash_crypto::BabyJubjubKeypair;

        let shared = test_shared("testnet");
        let payer = BabyJubjubKeypair::generate_deterministic(b"rpc_chan_payer");
        let payee = BabyJubjubKeypair::generate_deterministic(b"rpc_chan_payee");
        let ch_id = [0xABu8; 32];
        let ch_hex = format!("0x{}", hex_encode(&ch_id));

        // 1. Wrong chain_id (mainnet on testnet node) must be rejected with 400
        let mut wrong_open = ChannelOpen {
            channel_id: ch_id,
            chain_id: chain_id_for_network("mainnet"),
            payer_pubkey: payer.public_point,
            payee_pubkey: payee.public_point,
            deposit_pj: 50_000,
            dispute_window_blocks: DEFAULT_CHANNEL_DISPUTE_BLOCKS,
            expiry_height: 500,
            payer_signature: [0u8; 64],
        };
        wrong_open.payer_signature = payer.sign_message(&wrong_open.signing_digest());
        let bad_req = json!({
            "jsonrpc": "2.0", "id": 1, "method": "pcash_submitChannelAction",
            "params": [ChannelAction::Open(wrong_open)]
        });
        let bad_resp = String::from_utf8_lossy(&handle_http_request(&shared, "POST", "/", "127.0.0.1", bad_req.to_string().as_bytes())).into_owned();
        assert!(bad_resp.contains("400 Bad Request"));
        assert!(bad_resp.contains("ChainIdMismatch"));

        // 2. Valid Open queued via JSON-RPC, committed in block #1, and queried via pcash_getChannel
        let mut open = ChannelOpen {
            channel_id: ch_id,
            chain_id: chain_id_for_network("testnet"),
            payer_pubkey: payer.public_point,
            payee_pubkey: payee.public_point,
            deposit_pj: 50_000,
            dispute_window_blocks: DEFAULT_CHANNEL_DISPUTE_BLOCKS,
            expiry_height: 500,
            payer_signature: [0u8; 64],
        };
        open.payer_signature = payer.sign_message(&open.signing_digest());
        let open_req = json!({
            "jsonrpc": "2.0", "id": 2, "method": "pcash_submitChannelAction",
            "params": [ChannelAction::Open(open)]
        });
        let open_resp = String::from_utf8_lossy(&handle_http_request(&shared, "POST", "/", "127.0.0.1", open_req.to_string().as_bytes())).into_owned();
        assert!(open_resp.contains(r#""queued":true"#), "open_resp: {}", open_resp);

        // Mine block #1 (easy target in unit test) and drain pending channel action
        {
            let mut rt_ref = shared.lock().unwrap();
            let rt_mut = &mut *rt_ref;
            rt_mut.miner.mine_block(&mut rt_mut.db, &[], [0xFF; 32]);
            let acts: Vec<ChannelAction> = rt_mut.pending_channel_actions.drain(..).collect();
            let net = rt_mut.config.network.clone();
            for act in acts {
                rt_mut.db.apply_channel_action_for_latest_block(&act, &net).unwrap();
            }
        }

        let get_req = json!({ "jsonrpc": "2.0", "id": 3, "method": "pcash_getChannel", "params": [ch_hex] });
        let get_resp = String::from_utf8_lossy(&handle_http_request(&shared, "POST", "/", "127.0.0.1", get_req.to_string().as_bytes())).into_owned();
        assert!(get_resp.contains(r#""deposit_pj":"50000""#), "get_resp: {}", get_resp);
        assert!(get_resp.contains(r#""status":"Open""#));

        // 3. Cooperative close settles immediately in block #2
        let mut close = ChannelClose {
            channel_id: ch_id,
            chain_id: chain_id_for_network("testnet"),
            payee_amount_pj: 12_500,
            payer_refund_pj: 37_500,
            seq: 7,
            payer_signature: [0u8; 64],
            payee_signature: [0u8; 64],
        };
        let d = close.signing_digest();
        close.payer_signature = payer.sign_message(&d);
        close.payee_signature = payee.sign_message(&d);
        let close_req = json!({
            "jsonrpc": "2.0", "id": 4, "method": "pcash_submitChannelAction",
            "params": [ChannelAction::Close(close)]
        });
        let close_resp = String::from_utf8_lossy(&handle_http_request(&shared, "POST", "/", "127.0.0.1", close_req.to_string().as_bytes())).into_owned();
        assert!(close_resp.contains(r#""queued":true"#));
        {
            let mut rt_ref = shared.lock().unwrap();
            let rt_mut = &mut *rt_ref;
            rt_mut.miner.mine_block(&mut rt_mut.db, &[], [0xFF; 32]);
            let acts: Vec<ChannelAction> = rt_mut.pending_channel_actions.drain(..).collect();
            let net = rt_mut.config.network.clone();
            for act in acts {
                rt_mut.db.apply_channel_action_for_latest_block(&act, &net).unwrap();
            }
        }
        let closed_resp = String::from_utf8_lossy(&handle_http_request(&shared, "POST", "/", "127.0.0.1", get_req.to_string().as_bytes())).into_owned();
        assert!(closed_resp.contains(r#""payee_paid_pj":12500"#));
        assert!(closed_resp.contains(r#""payer_refunded_pj":37500"#));
        assert!(closed_resp.contains(r#""cooperative":true"#));
    }
}
