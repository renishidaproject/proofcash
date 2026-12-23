//! Multi-Node P2P Gossip, Peer Discovery, Invalid-Peer Banning, and Full-Block Validation Tests

use proofcash_circuits::{
    RecursiveFriProver, ShieldedSpendAir, SpendPublicInputs, SpendWitness, ZkTransactionProof,
};
use proofcash_core::{BlockHeader, Transaction};
use proofcash_crypto::{blake3_digest, goldilocks_hash, GoldilocksField};
use proofcash_node::p2p::{
    validate_and_apply_full_block, FullBlockMessage, PeerBook, MAX_PEERS, PEER_BAN_DURATION_SECS,
    PENALTY_INVALID_TX,
};
use proofcash_node::server::{
    broadcast_raw_tx_to_peer, discover_peers_from_peer, handle_p2p_connection, sync_blocks_from_peer,
    DaemonServerConfig, NodeRuntime,
};
use proofcash_storage::StateDatabase;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

fn make_node(label: &str, network: &str) -> Arc<Mutex<NodeRuntime>> {
    let cfg = DaemonServerConfig {
        datadir: PathBuf::from(format!("/tmp/proofcash_p2p_mesh_{}_{}", label, std::process::id())),
        network: network.to_string(),
        rpc_bind: "127.0.0.1".to_string(),
        rpc_port: 0,
        p2p_port: 0,
        seed_mode: false,
        enable_rpc: false,
        seed_peers: vec![],
    };
    Arc::new(Mutex::new(NodeRuntime::new(cfg, StateDatabase::new())))
}

fn spawn_single_p2p_listener(shared: Arc<Mutex<NodeRuntime>>, max_conns: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for stream in listener.incoming().take(max_conns) {
            if let Ok(sock) = stream {
                handle_p2p_connection(sock, Arc::clone(&shared));
            }
        }
    });
    addr
}

fn send_p2p_json(addr: &str, msg: &Value) -> Value {
    let mut sock = TcpStream::connect(addr).unwrap();
    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(3)));
    sock.write_all(format!("{}\n", msg).as_bytes()).unwrap();
    let mut line = String::new();
    let mut reader = BufReader::new(sock);
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(line.trim()).unwrap()
}

fn build_real_spend_tx(db: &mut StateDatabase) -> Transaction {
    let sk = [0x91u8; 32];
    let blinding_r = [0x24u8; 32];
    let input_value = 2000u64;
    let leaf = ShieldedSpendAir::compute_note_commitment(input_value, &blinding_r);
    let fund_hdr = BlockHeader {
        height: db.tip_height() + 1,
        prev_block_hash: db.tip_hash(),
        state_root: [0u8; 32],
        nullifier_root: [0u8; 32],
        recursive_proof: vec![],
        target: [0xFF; 32],
        nonce: 0,
        timestamp: db.headers.last().unwrap().timestamp + 600,
        reservoir_payout: 0,
    };
    db.commit_block(fund_hdr, &[leaf], &[]);
    let state_root = db.state_root();
    let leaf_index = db.mmr.leaf_count - 1;
    let (mmr_path, mmr_dirs) = db.mmr.proof_for_leaf(leaf_index).unwrap();

    let mut idx_bytes = [0u8; 32];
    idx_bytes[0..8].copy_from_slice(&(leaf_index as u64).to_le_bytes());
    let nullifier = goldilocks_hash(&sk, &idx_bytes);
    let witness = SpendWitness {
        secret_key: sk,
        leaf_index: leaf_index as u64,
        input_value,
        blinding_r,
        mmr_path,
        mmr_dirs,
        output_limbs: vec![[
            GoldilocksField::new(1900),
            GoldilocksField::ZERO,
            GoldilocksField::ZERO,
            GoldilocksField::ZERO,
        ]],
    };
    let public = SpendPublicInputs {
        nullifier,
        state_root,
        output_values: vec![1900],
        public_fee: 100,
        net_delta: 0,
    };
    let zk: ZkTransactionProof = ShieldedSpendAir::prove_transaction(&witness, &public).unwrap();
    Transaction {
        nullifiers: vec![nullifier],
        outputs: vec![],
        commutative_deltas: vec![],
        public_fee: 100,
        zk_proof: bincode::serialize(&zk).unwrap(),
    }
}

fn make_header_with_valid_stark(prev: &BlockHeader, state_root: [u8; 32]) -> BlockHeader {
    let parent_proof_hash = blake3_digest(&prev.recursive_proof);
    let stark = RecursiveFriProver::prove_inductive_step(
        &state_root,
        &prev.state_root,
        &parent_proof_hash,
    );
    BlockHeader {
        height: prev.height + 1,
        prev_block_hash: prev.block_hash(),
        state_root,
        nullifier_root: [0u8; 32],
        recursive_proof: bincode::serialize(&stark).unwrap(),
        target: [0xFF; 32],
        nonce: 0,
        timestamp: prev.timestamp + 600,
        reservoir_payout: 0,
    }
}

#[test]
fn peer_book_bounds_scoring_banning_and_expiry() {
    let mut book = PeerBook::new();
    let t0 = 1_800_000_000u64;

    for i in 0..(MAX_PEERS + 20) {
        let addr = format!("10.0.{}.{}:8333", i / 256, i % 256);
        let ok = book.record_peer(&addr, t0);
        if i < MAX_PEERS {
            assert!(ok, "expected peer {} to fit within MAX_PEERS", i);
        } else {
            assert!(!ok, "expected peer {} beyond MAX_PEERS to be rejected", i);
        }
    }
    assert_eq!(book.known_peers.len(), MAX_PEERS);

    let rogue = "10.0.0.1:8333";
    assert!(!book.penalize(rogue, PENALTY_INVALID_TX, t0));
    assert!(!book.is_banned("10.0.0.1:9999", t0));
    assert!(book.penalize("10.0.0.1:4444", PENALTY_INVALID_TX, t0));
    assert!(book.is_banned(rogue, t0 + 1));
    assert!(!book.known_peers.contains(rogue));
    assert!(!book.sample_peers(MAX_PEERS, t0 + 1).contains(&rogue.to_string()));
    assert_eq!(book.active_ban_count(t0 + 1), 1);

    // After ban expiry, peer is unbanned and can be recorded again
    let t_after = t0 + PEER_BAN_DURATION_SECS + 1;
    assert!(!book.is_banned(rogue, t_after));
    assert_eq!(book.active_ban_count(t_after), 0);
    assert!(book.record_peer(rogue, t_after));
}

#[test]
fn invalid_block_and_invalid_tx_peers_are_banned_over_tcp() {
    let node_block = make_node("ban_blk", "testnet");
    let addr_blk = spawn_single_p2p_listener(Arc::clone(&node_block), 2);
    let genesis = BlockHeader::genesis();
    let bad_hdr = make_header_with_valid_stark(&genesis, [0x42; 32]);
    let bad_msg = FullBlockMessage {
        header: bad_hdr,
        transactions: vec![],
        coinbase_miner: None,
    };

    let r1 = send_p2p_json(
        &addr_blk,
        &json!({
            "type": "PROOFCASH_BLOCK",
            "network": "testnet",
            "block": bad_msg
        }),
    );
    assert_eq!(r1["accepted"], json!(false));
    assert_eq!(r1["banned"], json!(true));
    assert_eq!(node_block.lock().unwrap().db.tip_height(), 0);

    // Reconnecting from same IP returns PROOFCASH_BANNED immediately
    let r2 = send_p2p_json(&addr_blk, &json!({ "type": "PROOFCASH_GET_PEERS" }));
    assert_eq!(r2["type"], json!("PROOFCASH_BANNED"));

    // Two invalid raw transactions (50 penalty each = 100) trigger a ban
    let node_tx = make_node("ban_tx", "testnet");
    let addr_tx = spawn_single_p2p_listener(Arc::clone(&node_tx), 3);
    let bad_tx = Transaction {
        nullifiers: vec![[0x11; 32]],
        outputs: vec![],
        commutative_deltas: vec![],
        public_fee: 10,
        zk_proof: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };
    let bad_b64 = proofcash_node::p2p::b64_encode_wire(&bincode::serialize(&bad_tx).unwrap());

    let t1 = send_p2p_json(
        &addr_tx,
        &json!({ "type": "PROOFCASH_TX_RAW", "network": "testnet", "tx_b64": bad_b64 }),
    );
    assert_eq!(t1["accepted"], json!(false));
    assert_eq!(t1["banned"], json!(false));

    let t2 = send_p2p_json(
        &addr_tx,
        &json!({ "type": "PROOFCASH_TX_RAW", "network": "testnet", "tx_b64": bad_b64 }),
    );
    assert_eq!(t2["accepted"], json!(false));
    assert_eq!(t2["banned"], json!(true));

    let t3 = send_p2p_json(&addr_tx, &json!({ "type": "PROOFCASH_HELLO" }));
    assert_eq!(t3["type"], json!("PROOFCASH_BANNED"));
}

#[test]
fn live_raw_tx_gossip_and_peer_discovery_with_network_isolation() {
    let node_b = make_node("gossip_b", "testnet");
    let real_tx = {
        let mut rt = node_b.lock().unwrap();
        let tx = build_real_spend_tx(&mut rt.db);
        rt.peer_book.record_peer("198.51.100.10:8333", 1_800_000_000);
        rt.peer_book.record_peer("198.51.100.11:8333", 1_800_000_000);
        tx
    };
    let addr_b = spawn_single_p2p_listener(Arc::clone(&node_b), 4);

    // 1. Valid real ZK transaction gossiped over TCP enters Node B's mempool
    let accepted = broadcast_raw_tx_to_peer(&addr_b, "testnet", &real_tx).unwrap();
    assert!(accepted, "valid MMR-bound DEEP-FRI tx should be accepted over PROOFCASH_TX_RAW");
    assert_eq!(node_b.lock().unwrap().mempool.len(), 1);

    // 2. Same-network node discovers peers; cross-network node rejects them
    let node_c = make_node("gossip_c_test", "testnet");
    let added_same = discover_peers_from_peer(&node_c, &addr_b);
    assert!(added_same >= 2, "expected at least 2 discovered peers, got {}", added_same);
    assert!(node_c.lock().unwrap().peer_book.known_peers.contains("198.51.100.10:8333"));

    let node_mainnet = make_node("gossip_main", "mainnet");
    assert_eq!(discover_peers_from_peer(&node_mainnet, &addr_b), 0);
    assert_eq!(sync_blocks_from_peer(&node_mainnet, &addr_b), 0);
}

#[test]
fn validate_full_block_rejects_forged_tx_and_double_spend_without_mutating_db() {
    let mut db = StateDatabase::new();
    let real_tx = build_real_spend_tx(&mut db);
    let prev = db.headers.last().unwrap().clone();
    let tip_before = db.tip_height();
    let root_before = db.state_root();
    let now_secs = prev.timestamp + 1200;

    // 1. Forged transaction STARK inside block with valid header STARK (tamper proof body, not public_inputs)
    let mut forged_tx = real_tx.clone();
    let last_idx = forged_tx.zk_proof.len() - 1;
    forged_tx.zk_proof[last_idx] ^= 0xFF;
    let blk_forged = FullBlockMessage {
        header: make_header_with_valid_stark(&prev, [0x55; 32]),
        transactions: vec![forged_tx],
        coinbase_miner: None,
    };
    let err_forged = validate_and_apply_full_block(&mut db, &blk_forged, now_secs).unwrap_err();
    assert_eq!(
        err_forged, "ERR_INVALID_BLOCK_TX_STARK",
        "expected STARK verification failure for tampered proof body, got: {}",
        err_forged
    );
    assert_eq!(db.tip_height(), tip_before);
    assert_eq!(db.state_root(), root_before);

    // 2. Duplicate intra-block nullifier (two copies of the same valid tx)
    let blk_dup = FullBlockMessage {
        header: make_header_with_valid_stark(&prev, [0x66; 32]),
        transactions: vec![real_tx.clone(), real_tx],
        coinbase_miner: None,
    };
    assert_eq!(
        validate_and_apply_full_block(&mut db, &blk_dup, now_secs),
        Err("ERR_INVALID_BLOCK_DOUBLE_SPEND")
    );
    assert_eq!(db.tip_height(), tip_before);
    assert_eq!(db.state_root(), root_before);
    assert!(db.get_block_txs(prev.height + 1).is_empty());

    // 3. Mismatched coinbase_miner must fail deterministic post-block MMR state_root check
    let mut tmp_miner_db = db.clone();
    let mut miner = proofcash_node::PoSWMiner::new([0x33u8; 32]);
    let mined_hdr = miner.mine_block(&mut tmp_miner_db, &[], [0xFF; 32]);
    let wrong_coinbase = FullBlockMessage {
        header: mined_hdr,
        transactions: vec![],
        coinbase_miner: Some([0x99u8; 32]),
    };
    assert_eq!(
        validate_and_apply_full_block(&mut db, &wrong_coinbase, now_secs),
        Err("ERR_BLOCK_STATE_ROOT_MISMATCH")
    );
    assert_eq!(db.tip_height(), tip_before);
    assert_eq!(db.state_root(), root_before);

    // 4. Invalid candidate fork passed to reorganize_chain_at_time must leave state untouched
    let bad_fork_hdr = make_header_with_valid_stark(&db.headers[0], [0x77; 32]);
    assert!(db
        .reorganize_chain_at_time(0, vec![bad_fork_hdr], vec![], now_secs)
        .is_err());
    assert_eq!(db.tip_height(), tip_before);
    assert_eq!(db.state_root(), root_before);
}
