//! Persistent HTTP/1.1 JSON-RPC & P2P Gossip Server for `proofcashd`
//!
//! Runs continuously under systemd on Linux VPS seed/RPC nodes:
//! - Binds JSON-RPC & local P2P relay HTTP endpoints on `--rpc-bind`:`--rpc-port` (default 127.0.0.1:8332)
//! - Binds P2P TCP & UDP discovery/handshake sockets on 0.0.0.0:`--p2p-port` (default 8333)
//! - Enforces 64 KB payload ceiling, CORS, pre-launch Mainnet Genesis lock (Jan 1, 2027),
//!   per-IP miner slot leases, and atomic disk persistence of `StateDatabase`.

use crate::mempool::Mempool;
use crate::miner::PoSWMiner;
use crate::rpc::NodeRpcHandler;
use proofcash_core::block::GENESIS_BLOCK_HASH;
use proofcash_core::{address_prefix_for_network, Transaction};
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
pub const MAX_P2P_BACKLOG: usize = 50;
pub const MINER_LEASE_SECS: u64 = 15 * 60;
pub const MAINNET_ACTIVATION_UNIX_SECS: u64 = 1_798_729_200; // Jan 1, 2027 00:00:00 JST (15:00:00 UTC Dec 31 2026)

#[derive(Clone, Debug)]
pub struct DaemonServerConfig {
    pub datadir: PathBuf,
    pub network: String,
    pub rpc_bind: String,
    pub rpc_port: u16,
    pub p2p_port: u16,
    pub seed_mode: bool,
    pub enable_rpc: bool,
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
    pub miner: PoSWMiner,
    pub p2p_recent: VecDeque<Value>,
    pub seen_p2p_ids: HashSet<String>,
    pub ip_leases: HashMap<String, IpLease>,
    pub peers: HashSet<String>,
    pub state_file: PathBuf,
}

impl NodeRuntime {
    pub fn new(config: DaemonServerConfig, db: StateDatabase) -> Self {
        let state_file = config.datadir.join("state.bin");
        Self {
            config,
            db,
            mempool: Mempool::new(),
            miner: PoSWMiner::default(),
            p2p_recent: VecDeque::with_capacity(MAX_P2P_BACKLOG),
            seen_p2p_ids: HashSet::new(),
            ip_leases: HashMap::new(),
            peers: HashSet::new(),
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

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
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

    if body_bytes.len() > MAX_HTTP_BODY_BYTES {
        return build_http_response(
            413,
            "Payload Too Large",
            r#"{"error":"ERR_PAYLOAD_TOO_LARGE: Exceeds 64 KB limit"}"#,
        );
    }

    let clean_path = path.split('?').next().unwrap_or(path);
    let body_str = String::from_utf8_lossy(body_bytes);

    if clean_path == "/health" && method.eq_ignore_ascii_case("GET") {
        let rt = shared.lock().unwrap();
        let best_hash = format!("0x{}", hex_encode(&rt.db.tip_hash()));
        let payload = json!({
            "status": "online",
            "service": "proofcashd",
            "version": "1.2.0",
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
        let params = req.get("params").and_then(|v| v.as_array()).cloned().unwrap_or_default();

        let mut rt = shared.lock().unwrap();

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
                    "locked_prelaunch": is_prelaunch_mainnet(&rt.config.network),
                    "peers_connected": rt.peers.len()
                })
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
                let prelaunch_mainnet = is_prelaunch_mainnet(&rt.config.network);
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
                    if let Ok(tx_struct) = serde_json::from_value::<Transaction>(first.clone()) {
                        let mem_res = {
                            let rt_ref = &mut *rt;
                            NodeRpcHandler::send_raw_transaction(&mut rt_ref.mempool, &rt_ref.db, tx_struct)
                        };
                        match mem_res {
                            Ok(txid) => json!(txid),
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
                        json!({ "txid": txid, "accepted": true, "network": rt.config.network })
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

    if content_length > MAX_HTTP_BODY_BYTES {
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

fn spawn_p2p_listeners(p2p_port: u16, shared: Arc<Mutex<NodeRuntime>>) {
    let bind_addr = format!("0.0.0.0:{}", p2p_port);

    // TCP P2P Gossip & Handshake Socket (Port 8333)
    match TcpListener::bind(&bind_addr) {
        Ok(listener) => {
            println!("-> [P2P] TCP Gossip Mesh listening on {}", bind_addr);
            let shared_tcp = Arc::clone(&shared);
            thread::spawn(move || {
                for stream_res in listener.incoming() {
                    if let Ok(mut sock) = stream_res {
                        let shared_conn = Arc::clone(&shared_tcp);
                        thread::spawn(move || {
                            let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                            let _ = sock.set_write_timeout(Some(Duration::from_secs(3)));
                            let peer = sock
                                .peer_addr()
                                .map(|a| a.to_string())
                                .unwrap_or_else(|_| "unknown".to_string());
                            let hello = {
                                let mut rt = shared_conn.lock().unwrap();
                                rt.peers.insert(peer);
                                json!({
                                    "type": "PROOFCASH_HELLO",
                                    "version": "1.2.0",
                                    "network": rt.config.network,
                                    "height": rt.db.tip_height(),
                                    "bestblockhash": format!("0x{}", hex_encode(&rt.db.tip_hash()))
                                })
                                .to_string()
                            };
                            let _ = sock.write_all(hello.as_bytes());
                            let _ = sock.write_all(b"\n");
                            let _ = sock.shutdown(Shutdown::Both);
                        });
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

    // Background periodic checkpoint thread
    let shared_ckpt = Arc::clone(&shared);
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(60));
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
        assert!(info_str.contains("1798729200000"));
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
}
