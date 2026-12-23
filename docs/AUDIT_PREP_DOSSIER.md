# ProofCash External Audit Prep Dossier (`v2.0.0-rc3` — Plonky3 `0.3.0` Snapshot)

> **Honest Pre-Audit Status:** ProofCash is a **pre-audit prototype** targeting Mainnet Genesis activation on **July 1, 2027 00:00:00 JST** (`1814367600` unix seconds). Moving the STARK prover backend to **Plonky3 `0.3.0`** replaces our custom hand-rolled FRI verifier with community-maintained polynomial IOP machinery, **but our custom AIR circuits, consensus rules, and public-input bindings still require an independent third-party cryptographic audit** before real value is deposited.

---

## 1. Crate-by-Crate Audit Scope

| Crate | Role | Primary Audit Focus |
| --- | --- | --- |
| `proofcash-crypto` | Goldilocks field (`p = 2^64 - 2^32 + 1`), `GoldilocksExt2`, Grain-LFSR Poseidon2, projective BabyJubjub Schnorr, `ProofCash_PoSW_v2`, P-256 verification | Field reduction edge cases, canonical encodings, curve subgroup checks, domain separation |
| `proofcash-core` | `BlockHeader`, integer `Q32.32` PID difficulty, `MerkleMountainRange`, `channel.rs` (unidirectional BabyJubjub channels, 144-block dispute window), `reorg.rs` | Consensus arithmetic overflow, MTP & future drift bounds, channel replay/dispute safety, MMR proof soundness |
| `proofcash-engine` | Integer `1e9` `PidFeeReservoir`, monoid precedence keys | Conservation laws, clamping against `MAX_PICO_JOULES` |
| `proofcash-circuits` | **Plonky3 `0.3.0` (`p3-uni-stark`, `p3-fri`, `p3-goldilocks`, `p3-blake3`, `p3-merkle-tree`, `p3-challenger`)**: `p3_backend.rs`, `fri_verifier.rs` (`BlockStateP3Air`, `TwoAdicFriPcs`), `spend_air.rs` (`SpendStateP3Air`, `HidingFriPcs` + `MerkleTreeHidingMmcs`), `range_check.rs`, `babyjubjub_air.rs` | Constraint completeness & soundness, Fiat-Shamir domain tags, `GoldilocksWasmChallenger` parity, `degree_bits` tail guard |
| `proofcash-storage` | `StateDatabase`, `historical_state_roots`, `undo_log`, `fsync` + `.corrupt.<ts>` recovery, atomic re-org rollback | Crash consistency, undo completeness across MMR/nullifiers/channels/tx_index |
| `proofcash-node` | `mempool.rs`, `miner.rs`, `p2p.rs` (`PeerBook`, banning, `FullBlockMessage` with `coinbase_miner` state-root check), `server.rs` (HTTP RPC 64 KB cap / 256 KB strictly for `sendrawtransaction` + TCP/UDP P2P) | DoS amplification, cross-network isolation, malformed frame handling, state-root reconstruction |
| `proofcash-wasm` | Zero-`wasm-bindgen` C-ABI client prover (`635 KB` `wallet/proofcash_wasm.wasm`, custom `getrandom` via `env.pcash_host_random`) | Memory safety of `pcash_alloc`/`pcash_free`, error propagation, parity with native prover |
| `formal/proofcash-verify` | Lean 4.11 formal models (`SupplyCap.lean`, `Soundness.lean`) | Alignment between Lean theorems and Rust implementation |

---

## 2. Exact Plonky3 `0.3.0` STARK Soundness Parameters & Measured Benchmarks

Directly from `crates/proofcash-circuits/src/recursive/p3_backend.rs`:

| Parameter | Previous Custom FRI | Current Plonky3 `0.3.0` |
| --- | --- | --- |
| Base field | Goldilocks `F_p`, `p = 2^64 - 2^32 + 1` | Goldilocks `p3_goldilocks::Goldilocks` |
| Extension field | `E = F_p[X]/(X^2 - 7)` | `BinomialExtensionField<Goldilocks, 2>` (`X^2 - 7`, ~128-bit OOD) |
| Block PCS | Custom coset FRI | `TwoAdicFriPcs` + `MerkleTreeMmcs` (Blake3, deterministic) |
| Spend PCS | Custom coset FRI | **`HidingFriPcs` + `MerkleTreeHidingMmcs`** (4 Goldilocks = 256-bit leaf salt + 4 random codewords) |
| `P3_LOG_BLOWUP` | `3` (`8x`) | `3` (`8x`, `rho = 1/8`, covers degree-7 Poseidon2 S-box) |
| `P3_NUM_QUERIES` | `18` | **`28`** |
| `P3_POW_BITS` | `16` | `16` |
| **Conjectured ethSTARK soundness** | `70 bits` | **`100 bits`** (`3 * 28 + 16`) |
| **Provable Johnson-bound soundness** | `43 bits` | **`58 bits`** (`1.5 * 28 + 16`) |
| Block STARK proof size | `24,232` B (`23.66 KB`) | **`51,258` B (`50.06 KB`)** — fits 64 KB block header cap |
| ZK Spend STARK proof size | `44,688` B (`43.6 KB`) | **`155,634` B (`151.99 KB`)** — `207.6 KB` `b64:` wire tx (256 KB raw-tx cap) |
| WASM binary size | `424 KB` | **`635 KB`** |
| Node.js WASM prove (incl. self-verify) | `974 ms` | **`584 ms`** (**1.67x faster** despite stronger 100-bit ZK hiding!) |
| Node.js WASM verify | `26 ms` | **`43 ms`** |

### Two Real Security/Portability Bugs Found & Fixed During Migration
1. **`p3-uni-stark 0.3.0` unchecked `1 << degree_bits` panic on corrupted proof bytes:** Flipping the trailing byte of `Proof` caused a shift-overflow panic in `verifier.rs:39`. Guarded strictly before deserialization in both `fri_verifier.rs` (`degree_bits == 1`) and `spend_air.rs` (`degree_bits` in `{5, 6}`).
2. **`p3-challenger 0.3.0` 32-bit WASM truncation bug:** `SerializingChallenger64::sample_bits` checked `(1 << bits) <= F::ORDER_U64 as usize`, truncating Goldilocks order `2^64 - 2^32 + 1` to `1` on `wasm32-unknown-unknown` and trapping inside `grind()`. Fixed via byte-for-byte compatible `GoldilocksWasmChallenger` using `(1u64 << bits) <= Val::ORDER_U64`.

### Canonical Plonky3 Genesis Block #0
- **Block Hash:** `0x18d9f353bf5113fda10194ba726c82f5f80452ad78894de17ac9402feb903c39`
- **PoSW v2 Hash:** `0x00003d8461479dd5889b2824a8fd03e4f56b40b7d5050ad913cd92e64e524772`
- **PoSW v2 Nonce:** `219,577`
- **Genesis Proof Size:** `51,258` bytes (`50.06 KB`), Blake3 `3e77d986e5a7e96510ca00be45b323d269c3961300ef0f607c81ac0a61e35e4e`

---

## 3. Known Remaining Open Items (Pre-Launch Checklist)

1. **Provable (Worst-Case) Soundness Margin:** Conjectured ethSTARK soundness is now **100 bits**, while provable Johnson-bound soundness is **58 bits**. External auditors should confirm whether `log_blowup = 3, num_queries = 28, pow = 16` meets the threat model or whether `num_queries` / `log_blowup` / `pow` should be raised further (e.g., to 128 bits conjectured).
2. **Mandatory `coinbase_miner` Persistence:** Persist `block_miners` inside a versioned `state.bin` format so `PROOFCASH_GET_BLOCKS` always includes `coinbase_miner`.
3. **Header-to-Body Channel Commitments:** Commit L1 payment channel transitions (`channel_root`) into block headers for full P2P consensus replay.
4. **Full P2P Transport Encryption:** `proofcashd` P2P uses plain newline-delimited JSON TCP frames with host-key banning (`PeerBook`), without encrypted Noise transport or persisted ban lists.
5. **Independent Third-Party Audit:** No external cryptographic audit has been completed yet.
6. **Real Maintainer GPG Clearsigning:** `release/RELEASE_MANIFEST.asc` remains honestly marked `UNSIGNED_PROTOTYPE_SNAPSHOT_PENDING_AUDIT_AND_GPG_CLEARSIGN`.

---

## 4. Offline Maintainer GPG Clearsigning Procedure

Run strictly on an offline/air-gapped machine holding your real maintainer PGP private key:

```bash
gpg --armor --detach-sign --output release/SHA256SUMS.txt.asc release/SHA256SUMS.txt
gpg --clearsign --output release/RELEASE_MANIFEST.asc release/RELEASE_MANIFEST.txt
gpg --verify release/SHA256SUMS.txt.asc release/SHA256SUMS.txt
gpg --verify release/RELEASE_MANIFEST.asc
```
