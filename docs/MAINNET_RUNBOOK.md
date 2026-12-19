# ProofCash Protocol — Mainnet Pre-Flight & Operational Runbook

> **Target Activation Timestamp:** `1798729200000` (January 1, 2027 00:00:00 JST / December 31, 2026 15:00:00 UTC)  
> **Repository:** [`https://github.com/renishidaproject/proofcash.git`](https://github.com/renishidaproject/proofcash.git)  
> **Radicle URN:** `rad:zHqa2hHCU4ARpLvjQCDNxJdc487F`  
> **License:** MIT-0 / Unlicense (Public Domain Dedication)  
> **Author:** Ren Ishida (`renishida@proton.me`)

---

## 1. Executive Summary & Genesis Invariants

ProofCash is an autonomous, post-quantum zero-knowledge thermodynamic settlement protocol. It achieves zero floating-point rounding errors through exact BigInt arithmetic ($10^{-12}$ pico-Joules precision), sub-45ms mobile ZK spend generation via Two-Tier WebAuthn NIST P-256 Enclave Delegation, and fair-launch issuance locked until January 1, 2027.

```mermaid
flowchart TD
    subgraph Layer1["Layer 1: Sovereign Settlement"]
        G0["Block #0 (Genesis Invariant)<br/>0.0000 PCASH Pre-mine<br/>FT 09/Oct/2026 Headline"]
        MMR["Post-Quantum MMR State Accumulator<br/>Poseidon2 Goldilocks Sponge"]
        PoSW["Continuous PoSW Subsidy Engine<br/>R(b) = R0 * e^(-lambda * b)"]
    end

    subgraph Layer2["Layer 2: Two-Tier Cryptographic Spend"]
        Enclave["Hardware Enclave (NIST P-256)<br/>Biometric TouchID/FaceID Assertion"]
        BabyJub["BabyJubjub Ephemeral Session Key<br/>1,842 Two-Tier AIR Constraints (<45ms)"]
        Monoid["Commutative Monoid Delta Engine<br/>Associative Batching & Overdraft Resolution"]
    end

    subgraph Relays["P2P Network & Edge Relays"]
        CF["Cloudflare Worker Edge Mesh (64 KB Cap)<br/>wss://relay.proofcash.org/ws"]
        LocalRelay["Local Node JSON-RPC Gateway<br/>https://rpc.proofcash.org"]
        Radicle["Radicle P2P Git Seed Mesh<br/>rad:zHqa2hHCU4ARpLvjQCDNxJdc487F"]
    end

    Layer1 --- Layer2
    Layer2 --- Relays
```

---

## 2. Mainnet Pre-Flight Invariant Checklist

All core protocol components must satisfy the following cryptographic and economic invariants:

| Invariant | Specification | Verification Method | Status |
|:----------|:--------------|:-------------------|:------:|
| **Fair Launch** | Strictly 0.0000 PCASH pre-mine; 0 developer allocation; 0 insider tokens | `audit_purity.py` & `genesis_block.json` | **VERIFIED** |
| **Supply Ceiling** | Asymptotic limit $\int_0^\infty R_0 e^{-\lambda b} db = 1,000,000,000$ PCASH ($10^{21}$ pJ) | `SupplyCap.lean` (Lean 4 Formal Proof) | **VERIFIED** |
| **Exact Accounting** | Exact string-split BigInt fixed-point math down to 1 pJ ($10^{-12}$ PCASH) | `fuzz_mainnet_e2e.py` (500 fuzz vectors) | **VERIFIED** |
| **Cross-Chain Replay** | Challenge prefix bound to `ProofCash_Delegation_v1:<networkId>:` | `verify_wallet.py` | **VERIFIED** |
| **Guarded Tier-1 Caps** | Mainnet maximum per-spend $\le 50$ PCASH; maximum vault balance $\le 500$ PCASH | `wallet-engine.js` line 950+ | **VERIFIED** |
| **PoSW Relay Filter** | Blocks submitted to `/p2p/broadcast` must satisfy target prefix $\le \text{0x00050000}$ | `scripts/testnet-relay.js` line 225+ | **VERIFIED** |
| **DoS Payload Budget** | Edge WebSocket and HTTP broadcast packets capped at strictly $\le 65,536$ bytes | `cloudflare-relay/worker.js` line 10+ | **VERIFIED** |
| **Privacy Quarantine** | Internal guides (`docs/NODE_OPERATOR_GUIDE.md`) quarantined from public git | File existence audit in release tree | **VERIFIED** |

---

## 3. Mainnet Node Architecture & Deployment Guide

### 3.1 Understanding the Moving Parts: Why GitHub + VPS?
* **GitHub Pages (`https://proofcash.org`):** Hosts the static website, web wallet, and block explorer. It costs $0 and is globally distributed. However, **GitHub cannot run background servers** or store the live blockchain database.
* **VPS Cloud Server (e.g., Hetzner, DigitalOcean):** Runs the actual 24/7 background node daemon (`proofcashd`) and database.
* **Nginx Reverse Proxy:** Runs on your VPS as a secure HTTPS front door with Let's Encrypt SSL, so mobile and web wallets can safely communicate with your node without browser security errors.

---

### 3.2 The 5 Types of Nodes in ProofCash

A single node is fine to start testing, but a production blockchain uses 5 node roles to stay decentralized and resilient:

```mermaid
flowchart TD
    subgraph Users["User Layer"]
        Wallet["Mobile & Web Wallet<br/>(proofcash.org/wallet)"]
        Explorer["Block Explorer<br/>(proofcash.org/explorer)"]
    end

    subgraph Cluster["Mainnet Node Roles"]
        RPC["1. RPC Gateway (Port 443)<br/>rpc.proofcash.org<br/>Answers wallet queries & broadcasts txs"]
        Seed["2. Seed Nodes (Port 8333)<br/>seed1 / seed2.proofcash.org<br/>Network phonebook for peer discovery"]
        Relay["3. WebSocket Relay (Port 443)<br/>relay.proofcash.org<br/>Live transaction gossip for web browsers"]
        Miners["4. Blake3 Mining Nodes<br/>Compute PoSW & mint new blocks"]
        Indexer["5. Archive / Indexer Node<br/>Fast search database for explorer"]
    end

    Users --> RPC
    Users <--> Relay
    RPC <--> Seed
    Seed <--> Miners
    Indexer <--> Miners
```

1. **RPC Gateway Node (`rpc.proofcash.org`):**
   * **What it does:** The HTTPS bridge for wallets. When a user opens their wallet, it asks `rpc.proofcash.org`: *"What is my balance?"* and *"Broadcast this transaction."*
   * **Port:** `443` (HTTPS)
2. **P2P Seed / Bootstrap Nodes (`seed1.proofcash.org`, `seed2.proofcash.org`):**
   * **What it does:** The "phonebook" of the network. When any new node or miner boots up, it contacts the seed node on port 8333 to discover other active peers.
   * **Port:** `8333` (TCP P2P Mesh)
3. **WebSocket Gossip Relay (`relay.proofcash.org`):**
   * **What it does:** Pushes live blocks and incoming transactions directly to web browsers in real-time.
   * **Port:** `443` (WSS)
4. **Mining / Validator Nodes:**
   * **What it does:** Dedicated computers running the Blake3 PoSW hash algorithm to solve challenges, package zero-knowledge transactions, and earn block rewards.
   * **Port:** `8333` (TCP)
5. **Archive / Indexer Nodes:**
   * **What it does:** Keeps every historical transaction and address balance indexed in a fast database (PostgreSQL/RocksDB) so the Block Explorer can search instantly.

---

### 3.3 Why You Need More Than 1 Node: High Availability & Redundancy

If you only deploy a single VPS for `rpc.proofcash.org`:
* If that server restarts for OS updates, or its hosting provider has network issues, **all mobile and web wallets stop working**.
* If a new miner starts up, they have only one peer to connect to (centralized point of failure).

#### The Recommended "Lean 3-Node Mainnet Cluster" (~$15–$20/Month Total):
To make the network resilient, set up 2 to 3 small VPS instances ($4–$6/month each) in different parts of the world:

| Node | Location | Recommended Host | Roles |
| :--- | :--- | :--- | :--- |
| **Node 1** | North America (US-East) | Hetzner / Vultr ($5/mo) | Primary RPC Gateway (`rpc-us`) + Seed Node 1 (`seed1.proofcash.org`) |
| **Node 2** | Europe (Frankfurt) | Hetzner / OVH (€4/mo) | Secondary Failover RPC (`rpc-eu`) + Seed Node 2 (`seed2.proofcash.org`) |
| **Node 3** | Asia or Dedicated Cloud | Linode / DigitalOcean ($6/mo) | WebSocket Relay (`relay.proofcash.org`) + Explorer Indexer |

> **Failover Tip:** Add both Node 1 and Node 2 IP addresses under `rpc.proofcash.org` in DNS (Round-Robin) or Cloudflare Load Balancing. If Node 1 ever goes offline, wallets automatically switch to Node 2 with zero downtime.

---

### 3.4 Simple 10-Minute Step-by-Step Setup

Setting up any ProofCash node (RPC or Seed) takes 4 simple steps:

#### Step 1: Get a Cloud VPS
* Rent an Ubuntu 22.04 or 24.04 LTS server (2 vCPUs, 4 GB RAM, 50 GB SSD).
* Note the server's public IPv4 address (e.g., `123.45.67.89`).

#### Step 2: Configure DNS (Namecheap or Cloudflare)
In your domain management for `proofcash.org`, add an **A Record**:
* **Type:** `A`
* **Host:** `rpc` (or `seed1`)
* **Value:** `<YOUR_SERVER_IP>`
* **TTL:** Automatic (or 5 minutes)

#### Step 3: Run the Turnkey Setup Script
SSH into your server and run this single command:
```bash
ssh root@<YOUR_SERVER_IP>

# Clone and run the turnkey installer
git clone https://github.com/renishidaproject/proofcash.git
cd proofcash
bash scripts/setup_node.sh rpc.proofcash.org renishida@proton.me mainnet
```

**What the script does automatically:**
1. Installs Rust, Nginx, Certbot, and build tools.
2. Compiles `proofcashd` in optimized release mode.
3. Sets up a 24/7 background system service (`proofcashd.service`) that automatically restarts if the server reboots.
4. Sets up Nginx reverse proxy with CORS headers and 64 KB anti-DoS protection.
5. Acquires a free Let's Encrypt SSL certificate (`https://`).

#### Step 4: Verify Your Node Is Live
Run this command from any computer to test your new node:
```bash
curl -X POST https://rpc.proofcash.org \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"pcash_getNodeInfo","id":1}'
```
You will receive an instant response showing the current block height, protocol version, and network status:
```json
{"jsonrpc":"2.0","result":{"network":"mainnet","version":"1.5-rc1","status":"synced"},"id":1}
```

---

### 3.5 How Community Members Run Sovereign Nodes

Anyone in the community can run a node on a home PC, Mac, or Linux machine without needing a public domain:
```bash
# Clone the repository
git clone https://github.com/renishidaproject/proofcash.git
cd proofcash/proofcash/crates/proofcash-node

# Compile and run
cargo build --release
./target/release/proofcashd --network mainnet --datadir ~/.proofcash/data --daemon
```
Because ProofCash uses **$O(1)$ Recursive STARK proofs** (proof size $< 43.2\text{ KB}$), consensus verification takes **less than 50 milliseconds per block**, running smoothly on any standard computer with minimal CPU and memory usage.

---

## 4. Multi-Device Resilience & Recovery Procedures

### 4.1 Device Re-Binding Prompt
When a user restores a wallet from an encrypted backup onto a new device:
1. The wallet detects that `proofcash_passkey_bound_<address>` is absent on this browser.
2. An amber banner (`#banner-rebind-passkey`) is displayed above the activity ledger.
3. Clicking **Bind This Device's Enclave** enrolls the local platform authenticator (TouchID, FaceID, Windows Hello) via WebAuthn NIST P-256, enabling local biometric spend authorization.

### 4.2 Offline Outbox Recovery
If a device sends a transfer while disconnected:
1. The transaction is retained in `outboxQueue` with state `QUEUED_OUTBOX`.
2. The user can click **Retry** to broadcast immediately once connection is restored.
3. The user can click **Cancel & Refund** at any time prior to broadcast:
   - The pending transaction is removed from the outbox.
   - The deducted principal and transaction fee are **instantly refunded** to the vault balance.
   - The ledger entry updates to `Cancelled & Refunded`.

---

## 5. Public Deployment Verification

The production release is deployed across the following public endpoints:

* **Official Portal & WebAuthn PWA:** [`https://proofcash.org`](https://proofcash.org) *(HTTPS Enforced)*
* **Backup Mirror:** [`https://renishidaproject.github.io/proofcash/`](https://renishidaproject.github.io/proofcash/)
* **Public Ledger Explorer:** [`https://proofcash.org/explorer/`](https://proofcash.org/explorer/)
* **Git Repository:** [`https://github.com/renishidaproject/proofcash.git`](https://github.com/renishidaproject/proofcash.git) *(Release Candidate `v1.5-rc1`)*
* **Radicle P2P URN:** `rad:zHqa2hHCU4ARpLvjQCDNxJdc487F`

---

## 6. Verification Gauntlet & Test Suite Reference

All test vectors and formal theorems can be verified locally using the automated suite:

```bash
# Execute formal verification & Lean 4 theorem checks
python proofcash_sim/verify_formal.py

# Execute Two-Tier Plonky3 AIR circuit constraints
python proofcash_sim/verify_circuits.py

# Execute core algorithmic engine (Goldilocks field, Poseidon2, Monoids)
python proofcash_sim/verify_engine.py

# Execute full node daemon & mempool double-spend checks
python proofcash_sim/verify_node.py

# Execute GPU Prover & Binius binary tower field pipeline
python proofcash_sim/verify_prover.py

# Execute WebAuthn passkey wallet PWA verification
python proofcash_sim/verify_wallet.py

# Execute end-to-end multi-node & edge miner fuzzing
python proofcash_sim/fuzz_mainnet_e2e.py

# Execute cypherpunk release manifest & string quarantine audit
python proofcash_sim/verify_release.py
python proofcash_sim/audit_purity.py
```

> [!TIP]
> Every script above must return `SUCCESS: ALL TESTS PASSED` before executing node daemon updates on live production networks.
