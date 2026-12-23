//! # proofcashd
//!
//! The ProofCash sovereign reference node daemon.
//! Author: Ren Ishida (October 2026)

use proofcash_node::{run_daemon, DaemonServerConfig, Mempool, NodeRpcHandler, PoSWMiner};
use proofcash_storage::StateDatabase;
use std::env;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const MAINNET_ACTIVATION_UNIX_SECS: u64 = 1_814_367_600;

#[derive(Debug, Clone)]
struct NodeConfig {
    datadir: String,
    rpc_bind: String,
    rpc_port: u16,
    p2p_port: u16,
    seed_mode: bool,
    enable_rpc: bool,
    network: String,
    is_daemon: bool,
    posw_threads: usize,
    seed_peers: Vec<String>,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            datadir: String::from(".proofcash/data"),
            rpc_bind: String::from("127.0.0.1"),
            rpc_port: 8332,
            p2p_port: 8333,
            seed_mode: false,
            enable_rpc: false,
            network: String::from("mainnet"),
            is_daemon: false,
            posw_threads: 4,
            seed_peers: Vec::new(),
        }
    }
}

fn print_help() {
    println!(r#"PROOFCASHD — Sovereign Thermodynamic Node Daemon v1.2
Usage: proofcashd [OPTIONS]

Options:
  -h, --help               Print this help message and exit
  -v, --version            Print version information and exit
      --datadir <PATH>     Specify data directory for state DB & MMR [default: .proofcash/data]
      --rpc-bind <IP>      Bind IP for HTTP JSON-RPC server [default: 127.0.0.1]
      --rpc-port <PORT>    JSON-RPC HTTP/WebSocket port [default: 8332]
      --p2p-port <PORT>    P2P TCP/UDP gossip mesh port [default: 8333]
      --seed-mode          Enable 24/7 P2P seed gossip & discovery listeners
      --addnode <HP>       Connect and sync headers from peer host:port (repeatable)
      --network <NET>      Network target: mainnet | testnet [default: mainnet]
      --daemon             Run continuously as background daemon service
      --posw-threads <N>   Number of worker threads for Blake3 PoSW [default: 4]
"#);
}

fn parse_cli_args() -> Option<NodeConfig> {
    let args: Vec<String> = env::args().collect();
    let mut config = NodeConfig::default();
    let mut i = 1;

    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return None;
            }
            "-v" | "--version" => {
                println!("proofcashd v2.0.0-rc2 (Blake3 PoSW v2, Two-Tier AIR, O(1) DEEP-FRI STARK)");
                return None;
            }
            "--datadir" => {
                if i + 1 < args.len() {
                    config.datadir = args[i + 1].clone();
                    i += 1;
                }
            }
            "--rpc-bind" => {
                if i + 1 < args.len() {
                    config.rpc_bind = args[i + 1].clone();
                    config.enable_rpc = true;
                    config.is_daemon = true;
                    i += 1;
                }
            }
            "--rpc-port" => {
                if i + 1 < args.len() {
                    if let Ok(port) = args[i + 1].parse::<u16>() {
                        config.rpc_port = port;
                        config.enable_rpc = true;
                    }
                    i += 1;
                }
            }
            "--p2p-port" => {
                if i + 1 < args.len() {
                    if let Ok(port) = args[i + 1].parse::<u16>() {
                        config.p2p_port = port;
                    }
                    i += 1;
                }
            }
            "--seed-mode" => {
                config.seed_mode = true;
                config.is_daemon = true;
            }
            "--addnode" | "--seed" => {
                if i + 1 < args.len() {
                    config.seed_peers.push(args[i + 1].clone());
                    i += 1;
                }
            }
            "--network" => {
                if i + 1 < args.len() {
                    config.network = args[i + 1].clone();
                    i += 1;
                }
            }
            "--daemon" => {
                config.is_daemon = true;
            }
            "--posw-threads" => {
                if i + 1 < args.len() {
                    if let Ok(threads) = args[i + 1].parse::<usize>() {
                        config.posw_threads = threads;
                    }
                    i += 1;
                }
            }
            _ => {
                eprintln!("Unknown argument: {}. Use --help for usage.", args[i]);
            }
        }
        i += 1;
    }

    if config.is_daemon && !config.seed_mode && !config.enable_rpc {
        config.enable_rpc = true;
    }

    Some(config)
}

fn expand_datadir(raw: &str) -> PathBuf {
    if let Some(stripped) = raw.strip_prefix("~/") {
        if let Ok(home) = env::var("HOME") {
            return PathBuf::from(home).join(stripped);
        }
    }
    PathBuf::from(raw)
}

fn main() {
    let config = match parse_cli_args() {
        Some(cfg) => cfg,
        None => return,
    };

    let datadir = expand_datadir(&config.datadir);
    let state_path = datadir.join("state.bin");
    let mut db = StateDatabase::load_or_create(&state_path);
    let mut mempool = Mempool::new();
    let mut miner = PoSWMiner::default();

    println!("========================================================");
    println!("  PROOFCASHD — Sovereign Thermodynamic Node Daemon v1.2 ");
    println!("  Author: Ren Ishida (October 2026)                     ");
    println!("========================================================");
    println!("-> Network Mode:        {}", config.network.to_uppercase());
    println!("-> Data Directory:      {}", datadir.display());
    println!("-> JSON-RPC Endpoint:   {}:{} (enabled={})", config.rpc_bind, config.rpc_port, config.enable_rpc);
    println!("-> P2P Mesh Port:       {} (seed={})", config.p2p_port, config.seed_mode);
    println!("-> PoSW Worker Threads: {}", config.posw_threads);
    println!("-> Daemon Loop Mode:    {}", if config.is_daemon { "Active (Persistent)" } else { "Single-Shot Verification" });

    println!("-> Genesis block loaded: State root = 0x{:02x}... | Tip height = #{}", db.state_root()[0], db.tip_height());
    println!("-> O(1) Recursive STARK verifier initialized (~43.2 KB proof budget)");
    println!("-> PID Thermodynamic Fee Reservoir: Kp=0.5, Ki=0.05, alpha=0.98");
    println!("-> Total Supply Cap: 1,000,000,000 PCASH (10^21 Pico-Joules)");

    if config.is_daemon {
        let daemon_cfg = DaemonServerConfig {
            datadir,
            network: config.network,
            rpc_bind: config.rpc_bind,
            rpc_port: config.rpc_port,
            p2p_port: config.p2p_port,
            seed_mode: config.seed_mode,
            enable_rpc: config.enable_rpc,
            seed_peers: config.seed_peers,
        };
        run_daemon(daemon_cfg, db);
        return;
    }

    // Single-shot diagnostic mode (honors Jul 1, 2027 Mainnet activation seal)
    let info = NodeRpcHandler::get_blockchain_info(&db, &miner);
    println!("\n[RPC] Initial Blockchain Status:");
    println!("  Height:           {}", info.blocks);
    println!("  State Root:       {}", info.state_root);
    println!("  Recursive Proof:  {:.2} KB", info.proof_size_kb);
    println!("  Reservoir Pool:   {} pJ", info.reservoir_balance);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if config.network.eq_ignore_ascii_case("mainnet") && now_secs < MAINNET_ACTIVATION_UNIX_SECS {
        println!("\n-> [SEALED] Mainnet Genesis Block #0 stays locked until Jul 1, 2027 00:00:00 JST.");
    } else {
        println!("\n-> Mining Block 1 via Proof-of-Succinct-Work...");
        let hashes = NodeRpcHandler::mine_blocks(&mut miner, &mut db, &mut mempool, 1);
        println!("  Mined Block 1 Hash: {}", hashes[0]);
        let updated_info = NodeRpcHandler::get_blockchain_info(&db, &miner);
        println!("  Updated Height:   {} | New State Root: {}", updated_info.blocks, updated_info.state_root);
    }
    println!("\n✓ Single-shot node check finished. Pass --daemon to bind persistent listeners.");
}
