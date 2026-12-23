//! Integration test proving `sync_headers_from_peer` rejects malicious/unworked headers
//! even when they carry a structurally valid recursive STARK proof.

use proofcash_circuits::RecursiveFriProver;
use proofcash_core::BlockHeader;
use proofcash_crypto::blake3_digest;
use proofcash_node::server::{sync_headers_from_peer, DaemonServerConfig, NodeRuntime};
use proofcash_storage::StateDatabase;
use serde_json::json;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

fn make_test_runtime() -> Arc<Mutex<NodeRuntime>> {
    let cfg = DaemonServerConfig {
        datadir: PathBuf::from(format!("/tmp/proofcash_sync_attack_{}", std::process::id())),
        network: "testnet".to_string(),
        rpc_bind: "127.0.0.1".to_string(),
        rpc_port: 0,
        p2p_port: 0,
        seed_mode: false,
        enable_rpc: false,
        seed_peers: vec![],
    };
    Arc::new(Mutex::new(NodeRuntime::new(cfg, StateDatabase::new())))
}

#[test]
fn rogue_peer_serving_unworked_header_with_valid_stark_is_rejected() {
    let genesis = BlockHeader::genesis();
    let parent_proof_hash = blake3_digest(&genesis.recursive_proof);
    let fake_state_root = [0x42u8; 32];
    let stark = RecursiveFriProver::prove_inductive_step(
        &fake_state_root,
        &genesis.state_root,
        &parent_proof_hash,
    );
    let stark_bytes = bincode::serialize(&stark).unwrap();

    // Rogue header has VALID recursive DEEP-FRI STARK proof, VALID prev_block_hash, VALID height,
    // VALID timestamp, BUT easy forged target `[0xFF; 32]` (no consensus PoSW work).
    let rogue_header = BlockHeader {
        height: 1,
        prev_block_hash: genesis.block_hash(),
        state_root: fake_state_root,
        nullifier_root: [0u8; 32],
        recursive_proof: stark_bytes,
        target: [0xFF; 32],
        nonce: 0,
        timestamp: genesis.timestamp + 600,
        reservoir_payout: 0,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_addr = listener.local_addr().unwrap().to_string();
    let resp_json = json!({
        "type": "PROOFCASH_HEADERS",
        "network": "testnet",
        "headers": [rogue_header],
    })
    .to_string();

    thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let mut line = String::new();
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            let _ = reader.read_line(&mut line);
            let _ = sock.write_all(format!("{}\n", resp_json).as_bytes());
        }
    });

    let victim = make_test_runtime();
    let added = sync_headers_from_peer(&victim, &peer_addr);
    assert_eq!(added, 0, "Rogue unworked header MUST be rejected during header sync");
    assert_eq!(victim.lock().unwrap().db.tip_height(), 0);
}
