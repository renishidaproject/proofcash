# ProofCash Testnet Quickstart & "Break Our Testnet" Guide

> **Pre-Audit Prototype Notice:** ProofCash is currently a pre-audit prototype (`v2.0.0-rc2`).
> Mainnet Genesis activation is locked until **July 1, 2027 00:00:00 JST** (`1814367600` unix seconds).
> All testing today runs strictly on the isolated **Testnet Sandbox** (`tpc1q` addresses, `tPCASH` unit).

---

## 1. Build `proofcashd` and `proofcash_wasm.wasm`

Requires Rust `1.86.0`:

```bash
rustup target add wasm32-unknown-unknown
cd proofcash
cargo build --release --bin proofcashd
cargo build -p proofcash-wasm --target wasm32-unknown-unknown --release
cargo test --workspace
```

Verify the prebuilt browser WASM binary matches SHA-256:

```bash
sha256sum ../wallet/proofcash_wasm.wasm
```

---

## 2. Run a Local Testnet Node

```bash
./target/release/proofcashd \
  --network testnet \
  --datadir ./testnet-data \
  --rpc-bind 127.0.0.1 \
  --rpc-port 8332 \
  --p2p-port 8333 \
  --enable-rpc
```

Check health:

```bash
curl http://127.0.0.1:8332/health
```

Query chain state:

```bash
curl -X POST http://127.0.0.1:8332/ \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getblockchaininfo","params":[]}'
```

---

## 3. Useful Testnet JSON-RPC Methods

| Method | Params | Purpose |
| --- | --- | --- |
| `getblockchaininfo` | `[]` | Height, tip hash, MMR state root, proof size, pre-launch lock status |
| `getmmrproof` | `[leaf_index]` or `["0x<commitment>"]` | Fetch live MMR inclusion path for client-side WASM proving |
| `sendrawtransaction` | `["b64:<bincode_tx>"]` | Submit a real DEEP-FRI `ZkTransactionProof` transaction to mempool |
| `pcash_submitChannelAction` | `[ChannelAction]` | Open / unilateral close / dispute / cooperative close L1 payment channel |
| `pcash_getChannel` | `["0x<channel_id>"]` | Inspect committed L1 payment channel status |
| `mineblocks` | `[count]` | Mine 1–10 blocks on Testnet (rejected with `403` on pre-launch Mainnet) |

---

## 4. Test the Browser WASM Prover (`wallet/proofcash_wasm.wasm`)

In Node.js 20+:

```bash
node -e "
const fs = require('fs');
const Prover = require('./wallet/wasm-prover.js');
(async () => {
  const p = new Prover();
  console.log('loaded:', await p.load(fs.readFileSync('./wallet/proofcash_wasm.wasm')));
  console.log('exports:', Object.keys(p.instance.exports));
})();
"
```

---

## 5. "Break Our Testnet" — What to Attack First

If you want to stress-test ProofCash before the external cryptographic audit, please try to break:

1. **STARK Soundness (`proofcash-circuits`):** Forge a spend proof (`ShieldedSpendAir`) or recursive block proof (`RecursiveFriVerifier`) that passes verification without a valid witness or known MMR root.
2. **Double-Spend & Re-Org Safety (`proofcash-storage`):** Trigger an intra-block duplicate nullifier, cross-branch replay, or channel state corruption across a fork rollback.
3. **P2P DoS & Poisoning (`proofcash-node/src/p2p.rs`):** Bypass `PeerBook` banning (`PROOFCASH_BANNED`), smuggle cross-network (`mainnet` vs `testnet`) packets, or crash `handle_p2p_connection` with oversized/malformed frames.
4. **Payment Channels (`proofcash-core/src/channel.rs`):** Settle a stale voucher after dispute, replay a voucher across chain IDs, or violate the `deposit_pj` conservation invariant.
5. **PoSW v2 Consensus (`proofcash-core/src/difficulty.rs`):** Produce a header that passes `commit_validated_block` with manipulated timestamp, easy target, or mutated header field.
6. **Wallet Client Isolation (`wallet/`):** Bypass the pre-launch Mainnet lock, cross-contaminate `tpc1q` and `pc1q` ledgers, or trigger a plaintext secret leak.

### Reporting Findings
Open a GitHub issue at `https://github.com/renishidaproject/proofcash/issues` (or email `renishida@proton.me` for sensitive security vulnerabilities) with:
- Exact commit hash and command/reproducer test
- Expected vs. actual result
- Minimal failing payload or Rust test snippet
