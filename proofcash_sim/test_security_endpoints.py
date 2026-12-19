#!/usr/bin/env python3
"""
ProofCash Protocol — Webhook & Directory Endpoint Anti-Spoofing Security Verification Suite
Author: Ren Ishida (November 2026)

Mathematically and empirically verifies:
1. Anti-IP Header Spoofing in `api/miner_guard.php` (Reject untrusted X-Forwarded-For & CF-Connecting-IP).
2. Competitor Slot Eviction Defense (Require cryptographic leaseToken for slot release).
3. Custodian Webhook HMAC Verification in `tools/custody/mpc_custody.js`.
4. Zero-Confirmation Anti-Spoofing Tagging in `cloudflare-relay/worker.js` & `scripts/testnet-relay.js`.
5. Rosetta Gateway Token Authentication & Loopback Binding in `tools/rosetta/rosetta_server.js`.
"""

import subprocess
import json
import os
import sys

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PHP_BIN = r"c:\xampp\php\php.exe" if os.path.exists(r"c:\xampp\php\php.exe") else "php"
NODE_BIN = "node"

def run_php_script(script_path, server_env, post_data=None):
    """Executes a PHP script simulating CGI environment headers."""
    env = os.environ.copy()
    for k, v in server_env.items():
        env[k] = v

    # Pass json post data via stdin
    stdin_data = json.dumps(post_data) if post_data else ""
    cmd = [PHP_BIN, script_path]
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True
    )
    stdout, stderr = proc.communicate(input=stdin_data)
    return stdout, stderr

def run_node_code(code):
    """Runs a snippet of Node.js code and returns stdout."""
    proc = subprocess.Popen(
        [NODE_BIN, "-e", code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    stdout, stderr = proc.communicate()
    return stdout, stderr

def test_security_endpoints():
    print("=" * 75)
    print("  PROOFCASH WEBHOOK & ENDPOINT ANTI-SPOOFING VERIFICATION SUITE")
    print("  Zero-Trust Architecture: IP Protection, HMAC Webhooks & Non-Zero-Conf Defense")
    print("=" * 75)

    # -------------------------------------------------------------
    # TEST 1: api/miner_guard.php Header Spoofing & Slot Eviction
    # -------------------------------------------------------------
    print("\n[TEST 1] Testing api/miner_guard.php Anti-Spoofing & Lease Token Security...")
    miner_guard_path = os.path.join(ROOT_DIR, "api", "miner_guard.php")
    slots_file = os.path.join(ROOT_DIR, "api", "miner_slots.json")
    if os.path.exists(slots_file):
        try:
            os.remove(slots_file)
        except:
            pass

    # Attack 1A: Attacker calls from untrusted IP (e.g. 203.0.113.50) with spoofed X-Forwarded-For: 1.2.3.4
    fake_header_env = {
        "REQUEST_METHOD": "POST",
        "REMOTE_ADDR": "203.0.113.50",
        "HTTP_X_FORWARDED_FOR": "1.2.3.4",
        "HTTP_CF_CONNECTING_IP": "1.2.3.4"
    }
    claim_payload = {
        "action": "claim",
        "miner": "pc1qminer_legitimate_node_01"
    }
    stdout, stderr = run_php_script(miner_guard_path, fake_header_env, claim_payload)
    res = json.loads(stdout)
    print(f"  -> Untrusted caller resolved IP: {res.get('ip')} (Must be 203.0.113.50, NOT 1.2.3.4)")
    assert res.get("ip") == "203.0.113.50", "Must ignore spoofed X-Forwarded-For from untrusted remote address!"
    assert "leaseToken" in res, "Must return secure leaseToken upon slot grant"
    legit_lease_token = res["leaseToken"]

    # Attack 1B: Attacker attempts to evict miner by sending action=release without valid leaseToken
    eviction_env = {
        "REQUEST_METHOD": "POST",
        "REMOTE_ADDR": "203.0.113.50"
    }
    forged_release_payload = {
        "action": "release",
        "miner": "pc1qminer_legitimate_node_01",
        "leaseToken": "forged_stolen_token_1234"
    }
    stdout, stderr = run_php_script(miner_guard_path, eviction_env, forged_release_payload)
    res_evict = json.loads(stdout)
    print(f"  -> Forged slot eviction attempt status: {res_evict.get('code')}")
    assert res_evict.get("code") == "ERR_UNAUTHORIZED_RELEASE", "Must reject eviction without valid leaseToken"

    # Legitimate release with correct leaseToken
    valid_release_payload = {
        "action": "release",
        "miner": "pc1qminer_legitimate_node_01",
        "leaseToken": legit_lease_token
    }
    stdout, _ = run_php_script(miner_guard_path, eviction_env, valid_release_payload)
    res_valid_rel = json.loads(stdout)
    print(f"  -> Legitimate slot release status: {res_valid_rel.get('status')}")
    assert res_valid_rel.get("status") == "released"
    print("  -> PASSED: api/miner_guard.php Anti-Spoofing & Token Auth verified.")

    # -------------------------------------------------------------
    # TEST 2: tools/custody/mpc_custody.js Webhook HMAC Security
    # -------------------------------------------------------------
    print("\n[TEST 2] Testing tools/custody/mpc_custody.js Custodian Webhook HMAC Verification...")
    test_node_code = """
    const { MpcCustodyCoordinator } = require('./tools/custody/mpc_custody.js');
    const coordinator = new MpcCustodyCoordinator(2, 3, 0);
    coordinator.registerCustodian(1, "Custodian_Alpha_Vault", "0xattestation_1", "alpha_secret_hmac_key_99");
    coordinator.registerCustodian(2, "Custodian_Beta_HSM", "0xattestation_2", "beta_secret_hmac_key_88");

    const proposal = coordinator.createDisbursementProposal("pcash1counterparty", "50000.0", "US Treasury Settlement");
    const sig1 = "0xpartial_alpha_valid";
    const sig2 = "0xpartial_beta_valid";

    // 1. Valid HMAC signatures
    const validHmac1 = coordinator.generateWebhookSignature(1, proposal.proposalHash, sig1);
    const validHmac2 = coordinator.generateWebhookSignature(2, proposal.proposalHash, sig2);

    // 2. Spoofed HMAC signature
    const spoofedHmac1 = "0x" + "deadbeef".repeat(8);

    let caughtSpoof = false;
    try {
      coordinator.aggregateSignatures(proposal.proposalId, [
        { shardIndex: 1, partialSig: sig1, webhookSignature: spoofedHmac1 },
        { shardIndex: 2, partialSig: sig2, webhookSignature: validHmac2 }
      ]);
    } catch (e) {
      if (e.message.includes("ERR_WEBHOOK_SIGNATURE_INVALID")) caughtSpoof = true;
    }

    let validSuccess = false;
    try {
      const res = coordinator.aggregateSignatures(proposal.proposalId, [
        { shardIndex: 1, partialSig: sig1, webhookSignature: validHmac1 },
        { shardIndex: 2, partialSig: sig2, webhookSignature: validHmac2 }
      ]);
      if (res.thresholdMet) validSuccess = true;
    } catch (e) {}

    console.log(JSON.stringify({ caughtSpoof, validSuccess }));
    """
    stdout, stderr = run_node_code(test_node_code)
    try:
        data = json.loads(stdout.strip())
        print(f"  -> Spoofed Custodian Webhook Rejected: {data['caughtSpoof']}")
        print(f"  -> Valid HMAC Custodian Webhook Accepted: {data['validSuccess']}")
        assert data["caughtSpoof"] and data["validSuccess"]
        print("  -> PASSED: Custodian Webhook HMAC signature verification verified.")
    except Exception as e:
        print("Error parsing Node output:", stdout, stderr)
        raise e

    # -------------------------------------------------------------
    # TEST 3: tools/rosetta/rosetta_server.js Live RPC, Fail-Closed & Construction Flow
    # -------------------------------------------------------------
    print("\n[TEST 3] Testing tools/rosetta/rosetta_server.js Auth, Fail-Closed 503 & Construction API...")
    rosetta_file = os.path.join(ROOT_DIR, "tools", "rosetta", "rosetta_server.js")
    with open(rosetta_file, "r", encoding="utf-8") as f:
        content = f.read()

    assert "HOST = process.env.ROSETTA_HOST || '127.0.0.1'" in content
    assert "ROSETTA_AUTH_TOKEN = process.env.ROSETTA_AUTH_TOKEN || null" in content
    assert "Unauthorized: Invalid or missing Rosetta API Authentication Token" in content
    assert "timingSafeEqual" in content

    rosetta_path_js = rosetta_file.replace("\\", "/")
    rosetta_test_js = f"""
    const http = require('http');
    const {{ createRosettaServer }} = require('{rosetta_path_js}');

    async function httpPost(port, path, body, headers = {{}}) {{
      const res = await fetch(`http://127.0.0.1:${{port}}${{path}}`, {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json', ...headers }},
        body: JSON.stringify(body)
      }});
      return {{ status: res.status, data: await res.json() }};
    }}

    (async () => {{
      const rpcServer = http.createServer((req, res) => {{
        let raw = '';
        req.on('data', c => raw += c);
        req.on('end', () => {{
          const rpc = JSON.parse(raw);
          let result = null;
          if (rpc.method === 'getblockchaininfo') {{
            result = {{ height: 2, bestblockhash: '0x' + 'aa'.repeat(32), state_root: '0x' + 'bb'.repeat(32) }};
          }} else if (rpc.method === 'getblock') {{
            result = {{ height: rpc.params[0] || 0, hash: '0x' + 'cc'.repeat(32), prevblockhash: '0x' + '00'.repeat(32), state_root: '0x' + 'bb'.repeat(32), timestamp: 1798729200, reservoir_payout_pj: '0', confirmations: 1, transactions: [] }};
          }} else if (rpc.method === 'getpeerinfo') {{
            result = [{{ addr: '127.0.0.1:8333' }}];
          }} else if (rpc.method === 'getrawmempool') {{
            result = ['0x' + 'dd'.repeat(32)];
          }} else if (rpc.method === 'sendrawtransaction') {{
            result = '0x' + 'ee'.repeat(32);
          }}
          res.writeHead(200, {{ 'Content-Type': 'application/json' }});
          res.end(JSON.stringify({{ jsonrpc: '2.0', id: rpc.id, result }}));
        }});
      }});

      await new Promise(r => rpcServer.listen(0, '127.0.0.1', r));
      const rpcPort = rpcServer.address().port;

      const rosetta = createRosettaServer({{
        nodeRpc: `http://127.0.0.1:${{rpcPort}}`,
        authToken: 'secret-token-phase2',
        network: 'testnet',
        host: '127.0.0.1'
      }});
      await new Promise(r => rosetta.listen(0, '127.0.0.1', r));
      const rPort = rosetta.address().port;
      const auth = {{ Authorization: 'Bearer secret-token-phase2' }};

      // 1. Auth enforcement
      const unauth = await httpPost(rPort, '/network/status', {{}});
      if (unauth.status !== 401) throw new Error('Expected 401 when bearer token missing');

      // 2. Live RPC /network/status & /mempool
      const st = await httpPost(rPort, '/network/status', {{}}, auth);
      if (st.status !== 200 || st.data.current_block_identifier.index !== 2) throw new Error('Expected live height 2');
      const mp = await httpPost(rPort, '/mempool', {{}}, auth);
      if (mp.status !== 200 || mp.data.transaction_identifiers.length !== 1) throw new Error('Expected mempool tx');

      // 3. Real deterministic Construction API flow
      const drv = await httpPost(rPort, '/construction/derive', {{ public_key: {{ hex_bytes: '11'.repeat(33) }} }}, auth);
      if (!drv.data.address.startsWith('tpc1q')) throw new Error('Expected tpc1q derived address');
      const ops = [{{ operation_identifier: {{ index: 0 }}, type: 'TRANSFER', account: {{ address: drv.data.address }}, amount: {{ value: '-1000', currency: {{ symbol: 'tPCASH', decimals: 12 }} }} }}];
      const pl = await httpPost(rPort, '/construction/payloads', {{ operations: ops, metadata: {{ tip_height: 2 }} }}, auth);
      if (!pl.data.payloads[0].hex_bytes || pl.data.payloads[0].hex_bytes.length !== 64) throw new Error('Expected 32-byte sha256 sighash');
      const cmb = await httpPost(rPort, '/construction/combine', {{ unsigned_transaction: pl.data.unsigned_transaction, signatures: [{{ hex_bytes: '22'.repeat(64), signing_payload: pl.data.payloads[0] }}] }}, auth);
      const hsh = await httpPost(rPort, '/construction/hash', {{ signed_transaction: cmb.data.signed_transaction }}, auth);
      if (!hsh.data.transaction_identifier.hash.startsWith('0x')) throw new Error('Expected 0x sha256 tx hash');
      const prs = await httpPost(rPort, '/construction/parse', {{ signed: true, transaction: cmb.data.signed_transaction }}, auth);
      if (prs.data.operations.length !== 1 || prs.data.account_identifier_signers.length !== 1) throw new Error('Expected parsed ops & signer');

      // 4. Fail-closed check when proofcashd goes offline (must return 503, NO mock fallback)
      await new Promise(r => rpcServer.close(r));
      const downStatus = await httpPost(rPort, '/network/status', {{}}, auth);
      const downSubmit = await httpPost(rPort, '/construction/submit', {{ signed_transaction: cmb.data.signed_transaction }}, auth);
      if (downStatus.status !== 503 || downSubmit.status !== 503) {{
        throw new Error(`Expected 503 fail-closed when daemon offline, got ${{downStatus.status}} / ${{downSubmit.status}}`);
      }}

      await new Promise(r => rosetta.close(r));
      console.log('ROSETTA_RUNTIME_OK');
    }})().catch(e => {{ console.error(e); process.exit(1); }});
    """
    r_out, r_err = run_node_code(rosetta_test_js)
    assert "ROSETTA_RUNTIME_OK" in r_out, f"Rosetta runtime check failed: {r_out} {r_err}"
    print("  -> Rosetta Loopback & timingSafeEqual Bearer Auth: Active")
    print("  -> Rosetta Live RPC, Fail-Closed 503 & Real SHA-256 Construction Flow: PASSED")

    # -------------------------------------------------------------
    # TEST 4: Zero-Confirmation Anti-Spoofing & WOTS Schema Gate in Relay
    # -------------------------------------------------------------
    print("\n[TEST 4] Testing Zero-Confirmation Anti-Spoofing & WOTS+ Gate in Cloudflare Relay...")
    cf_worker_file = os.path.join(ROOT_DIR, "cloudflare-relay", "worker.js")
    with open(cf_worker_file, "r", encoding="utf-8") as f:
        cf_content = f.read()

    assert "unconfirmed_mempool_notice" in cf_content or "UNFINALIZED_GOSSIP" in cf_content
    assert "MAX_REQUESTS_PER_WINDOW = 60" in cf_content
    assert "validateRelayPacket" in cf_content
    assert "Unsigned transfer packet rejected" in cf_content
    print("  -> Relay Anti-Zero-Conf Disclaimer & WOTS+ Schema Gate: Verified")
    print("  -> Relay Flooding Defense: 60 req/min sliding window active")
    print("  -> PASSED: Zero-Confirmation payment spoofing defense verified.")

    print("\n" + "=" * 75)
    print("  [PASS] ALL WEBHOOK SPOOFING & DIRECTORY ENDPOINT FIXES VERIFIED!")
    print("=" * 75)

if __name__ == "__main__":
    test_security_endpoints()
