# ProofCash Institutional Exchange Integration Guide
## Technical Standards for Tier-1 Centralized Exchanges (Binance, Coinbase, Bybit, OKX, Kraken)

> **Protocol:** ProofCash (`PCASH`) — Layer-1 Autonomous Thermodynamic Settlement Engine  
> **Network:** `mainnet`  
> **Target Genesis Timestamp:** `1798729200000` (January 1, 2027 00:00:00 JST / December 31, 2026 15:00:00 UTC)  
> **Specification Standard:** Coinbase Rosetta API v1.4.14 / JSON-RPC 2.0  
> **Author:** Ren Ishida (`renishida@proton.me`)  
> **Status:** Canonical Engineering Reference for Exchange Custody Teams

---

## 1. Executive Summary & Asset Parameters

ProofCash is an autonomous zero-knowledge Layer-1 cryptocurrency engineered with exact integer fixed-point accounting, commutative monoid state processing, and bounded re-org finality.

| Asset Property | Specification | Implementation Detail |
| :--- | :--- | :--- |
| **Asset Symbol** | `PCASH` | Standard ticker |
| **Asset Name** | ProofCash | Layer-1 native utility currency |
| **Base Currency Unit** | pico-Joule (`pJ`) | $1\text{ PCASH} = 1,000,000,000,000\text{ pJ} = 10^{12}\text{ pJ}$ |
| **Decimal Precision** | 12 Decimals | Exact string-split BigInt integer arithmetic |
| **Maximum Supply** | $1,000,000,000\text{ PCASH}$ ($10^{21}\text{ pJ}$) | Hard mathematical ceiling; 0 pre-mine |
| **Target Block Time** | 600 Seconds (10 Minutes) | Continuous PID difficulty governor (144 blocks/day) |
| **Consensus Engine** | Proof-of-Succinct-Work (PoSW) | Blake3 SIMD memory-hard sampling |
| **Standard Finality Horizon** | 32 Blocks (~5.3 hours) | `MAX_REORG_DEPTH = 32` |
| **Standard Custody Interface** | Coinbase Rosetta API v1.4.14 | Port 8080 (REST / JSON) |

---

## 2. Deposit Confirmation Policy (Anti-Double-Spend Matrix)

ProofCash consensus strictly enforces a **Bounded Re-Org Finality Horizon** (`MAX_REORG_DEPTH = 32`). Alternate chain forks branching deeper than 32 blocks are **automatically rejected as invalid by all consensus nodes**, regardless of cumulative work.

Exchanges should configure customer account deposit crediting according to the following tier matrix:

| Deposit Tier | Amount (USD Equivalent) | Required Confirmations | Elapsed Time | Risk Classification | Action Taken |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **Tier 1 (Retail Micro-Deposit)** | $< \$1,000$ | **6 Blocks** | ~60 Minutes | Very Low ($< 0.001\%$ fork probability) | Credit user account for instant spot trading |
| **Tier 2 (Standard Commercial)** | $\$1,000 - \$50,000$ | **12 Blocks** | ~2 Hours | Negligible ($< 10^{-6}$ fork probability) | Credit user account for trading and withdrawal |
| **Tier 3 (Institutional / Whale)** | $> \$50,000$ | **32 Blocks** | ~5.3 Hours | **100% Mathematical Finality** | Fully settled; completely outside re-org window |

```mermaid
flowchart LR
    A["Block 0: Deposit Broadcasted"] -->|"6 Confirmations (~60 min)"| B["Tier 1 Retail Credited<br/>($0 - $1,000)"]
    B -->|"12 Confirmations (~2 hrs)"| C["Tier 2 Standard Credited<br/>($1,000 - $50,000)"]
    C -->|"32 Confirmations (~5.3 hrs)"| D["Tier 3 Institutional Finality<br/>(100% Irreversible Horizon)"]
```

---

## 3. Coinbase Rosetta API Turnkey Integration

ProofCash includes a native implementation of the **Coinbase Rosetta API (v1.4.14)**, allowing exchange engineering teams to complete hot/cold wallet integration in under 48 hours.

### 3.1 1-Line Docker Deployment
```bash
# Pull and run the official Rosetta gateway container
docker run -d \
  --name proofcash-rosetta \
  -p 8080:8080 \
  -p 8333:8333 \
  -e NETWORK=mainnet \
  -e NODE_RPC_URL=http://127.0.0.1:8332 \
  proofcash/rosetta:v1.5-rc1
```

### 3.2 Key Rosetta Endpoints Reference

#### Query Network Status
```bash
curl -X POST http://localhost:8080/network/status \
  -H "Content-Type: application/json" \
  -d '{"network_identifier": {"blockchain": "proofcash", "network": "mainnet"}}'
```

#### Query Account Balance (Exact Pico-Joules)
```bash
curl -X POST http://localhost:8080/account/balance \
  -H "Content-Type: application/json" \
  -d '{
    "network_identifier": {"blockchain": "proofcash", "network": "mainnet"},
    "account_identifier": {"address": "pcash1exchange_hot_wallet"}
  }'
```
Response:
```json
{
  "block_identifier": {
    "index": 104250,
    "hash": "0xblock_104250_proofcash_blake3"
  },
  "balances": [
    {
      "value": "50000000000000000",
      "currency": {
        "symbol": "PCASH",
        "decimals": 12
      }
    }
  ]
}
```

---

## 4. Cold Storage & Air-Gapped Transaction Signing

Exchanges must keep institutional reserves in air-gapped cold storage. The Rosetta Construction API decouples transaction construction from signing:

```
[Online Host]               [Air-Gapped Cold HSM]               [Online Gateway]
      |                               |                                |
  1. Preprocess & Metadata            |                                |
      |--------------------------------------------------------------->|
  2. Return Unsigned Payload          |                                |
      |<---------------------------------------------------------------|
      |                               |                                |
  3. Transfer Payload via QR/USB      |                                |
      |============================-->|                                |
      |                           4. Offline Sign                      |
      |                              (HSM / Ed25519)                   |
      |                           5. Return Signed Payload             |
      |<==============================|                                |
      |                                                                |
  6. Submit Signed Raw Tx to Rosetta Gateway                           |
      |--------------------------------------------------------------->|
  7. Broadcast to Global P2P Mesh                                      |
```

---

## 5. Direct JSON-RPC Integration (`proofcashd`)

For exchanges implementing direct JSON-RPC drivers:

### 5.1 Query Confirmation & Finality Status (`pcash_getConfirmations`)
```bash
curl -X POST http://127.0.0.1:8332 \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "method": "pcash_getConfirmations",
    "params": ["0x9a3f2b..."],
    "id": 1
  }'
```
Response:
```json
{
  "jsonrpc": "2.0",
  "result": {
    "tx_hash": "0x9a3f2b...",
    "confirmations": 35,
    "status": "FINALIZED",
    "finalized": true,
    "blocks_to_finality": 0,
    "block_height": 104215,
    "tip_height": 104250
  },
  "id": 1
}
```

### 5.2 Query Network Security & Re-Org Telemetry (`pcash_getNetworkSecurityStatus`)
```bash
curl -X POST http://127.0.0.1:8332 \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "method": "pcash_getNetworkSecurityStatus",
    "id": 2
  }'
```
Response:
```json
{
  "jsonrpc": "2.0",
  "result": {
    "chain": "mainnet",
    "tip_height": 104250,
    "max_reorg_depth": 32,
    "finality_threshold": 32,
    "epoch_length_blocks": 720,
    "estimated_network_hashrate_th": 142.50,
    "current_difficulty": "0x00003fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "orphan_rate_24h": 0.0012,
    "longest_reorg_7d": 1,
    "is_epoch_checkpoint": false
  },
  "id": 2
}
```

---

## 6. Exact Integer Accounting Rule (Preventing Rounding Exploits)

> [!IMPORTANT]
> **Zero Floating Point Rule:** Exchanges MUST NEVER represent PCASH balances using IEEE-754 double-precision floating-point numbers (`f64` or JavaScript `Number`).

Always store internal exchange balances as 64-bit or 128-bit unsigned integers representing **pico-Joules**:
* $1.000000000000\text{ PCASH} = 10^{12}\text{ pJ} = 1,000,000,000,000\text{ integer}$
* $0.000100000000\text{ PCASH (Standard Fee)} = 10^8\text{ pJ} = 100,000,000\text{ integer}$

Any internal conversion should utilize exact integer division and remainder checks:
```javascript
// Exact BigInt Parsing (Provided in wallet-engine.js)
function pcashToPJ(pcashStr) {
  const parts = pcashStr.trim().split('.');
  const whole = BigInt(parts[0] || '0') * 1000000000000n;
  const fracStr = (parts[1] || '').padEnd(12, '0').slice(0, 12);
  const frac = BigInt(fracStr);
  return whole + frac;
}
```

---
*For direct exchange integration support, contact core engineering at: `renishida@proton.me`.*
