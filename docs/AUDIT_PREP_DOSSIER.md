# ProofCash External Audit Prep Dossier (`v2.0.0-rc2` Snapshot)

> **Honest Pre-Audit Status:** ProofCash is a **pre-audit prototype** targeting Mainnet Genesis activation on **July 1, 2027 00:00:00 JST** (`1814367600` unix seconds). Do **not** deposit real value until an independent cryptographic audit completes and reproducible tagged release binaries are clearsigned by the maintainer.

---

## 1. Crate-by-Crate Audit Scope

| Crate | Lines / Role | Primary Audit Focus |
| --- | --- | --- |
| `proofcash-crypto` | Goldilocks field (`p = 2^64 - 2^32 + 1`), `GoldilocksExt2`, Grain-LFSR Poseidon2, projective BabyJubjub Schnorr, `ProofCash_PoSW_v2`, P-256 verification | Field reduction edge cases, constant-time/canonical encodings, curve subgroup checks, domain separation |
| `proofcash-core` | `BlockHeader`, integer `Q32.32` PID difficulty, `MerkleMountainRange`, `channel.rs` (unidirectional BabyJubjub channels, 144-block dispute window), `reorg.rs` | Consensus arithmetic overflow, MTP & future drift bounds, channel replay/dispute safety, MMR proof soundness |
| `proofcash-engine` | Integer `1e9` `PidFeeReservoir`, monoid precedence keys | Conservation laws, clamping against `MAX_PICO_JOULES` |
| `proofcash-circuits` | `fri_verifier.rs` (coset-blinded DEEP-FRI STARK), `spend_air.rs` (MMR-bound `ZkTransactionProof`), `range_check.rs`, `babyjubjub_air.rs` | Constraint completeness & soundness, Fiat-Shamir transcript binding, query soundness, zero-knowledge blinding |
| `proofcash-storage` | `StateDatabase`, `historical_state_roots`, `undo_log`, `fsync` + `.corrupt.<ts>` recovery, atomic re-org rollback | Crash consistency, undo completeness across MMR/nullifiers/channels/tx_index |
| `proofcash-node` | `mempool.rs`, `miner.rs`, `p2p.rs` (`PeerBook`, banning, `FullBlockMessage`), `server.rs` (HTTP RPC + TCP/UDP P2P) | DoS amplification, cross-network isolation, malformed frame handling, state-root reconstruction |
| `proofcash-wasm` | Zero-extra-dependency C-ABI client prover (`424 KB` `wallet/proofcash_wasm.wasm`, custom `getrandom` via `env.pcash_host_random`) | Memory safety of `pcash_alloc`/`pcash_free`, error propagation, parity with native prover |
| `formal/proofcash-verify` | Lean 4.11 formal models (`SupplyCap.lean`, `Soundness.lean`) | Alignment between Lean theorems and Rust implementation |

---

## 2. Exact STARK Soundness Parameters (Honest Assessment)

Directly from `crates/proofcash-circuits/src/recursive/fri_verifier.rs`:

| Parameter | Current Value | Notes |
| --- | --- | --- |
| Base field | Goldilocks `F_p`, `p = 2^64 - 2^32 + 1` | ~64-bit native field |
| Extension field | `E = F_p[X]/(X^2 - 7)` | ~128-bit out-of-domain (OOD) soundness |
| Blowup factor (`FRI_BLOWUP`) | `8` (`rate rho = 1/8`) | `log2(1/rho) = 3` bits/query |
| Query count (`FRI_NUM_QUERIES`) | `18` | `18 * 3 = 54` bits (unique-decoding / conjectured) |
| Grinding (`FRI_POW_BITS`) | `16` bits | Fiat-Shamir Blake3 query grinding |
| **Total conjectured query soundness** | **`70 bits`** (`54 + 16`) | Below 100–128 bit production target |
| **Total provable Johnson-bound soundness** | **`43 bits`** (`18 * 1.5 + 16`) | Must be raised or replaced before Mainnet |
| Block STARK proof size | `24,200` B (`23.63 KB`; Genesis file `24,232` B) | Within 64 KB cap |
| Spend STARK proof size | `44,688`–`46,352` B (`43.6`–`45.3 KB`) | Within 48 KB cap; `59.7 KB` `b64:` wire tx |
| Measured WASM prove / verify (Node.js) | `974 ms` prove / `26 ms` verify | Single-threaded `wasm32-unknown-unknown` release |

### Required Pre-Mainnet Soundness Decision
Before removing the "pre-audit prototype" notice prior to **July 1, 2027**, either:
1. Raise `FRI_NUM_QUERIES` (`18 -> 28..38`), `FRI_BLOWUP` (`8 -> 16`), and `FRI_POW_BITS` (`16 -> 20..24`) and adjust `MAX_PROOF_SIZE_BYTES` accordingly, **or**
2. Migrate the STARK backend in `proofcash-circuits` to an audited external prover (e.g., **Plonky3** or **Stwo**) while preserving the `Transaction` / `BlockHeader` wire contract.

---

## 3. Known Remaining Open Items (Pre-Launch Checklist)

1. **Mandatory `coinbase_miner` Persistence:** `validate_and_apply_full_block` now deterministically reconstructs the coinbase note commitment and rejects `ERR_BLOCK_STATE_ROOT_MISMATCH` whenever `coinbase_miner` is supplied (or emission is 0). Persisting `block_miners` inside a versioned `state.bin` format so `PROOFCASH_GET_BLOCKS` always supplies `coinbase_miner` is queued for the pre-launch schema freeze.
2. **Header-to-Body Channel Commitments:** L1 payment channel transitions (`pcash_submitChannelAction`) are validated, queued, applied at tip height, and rolled back on re-org, but are not yet committed into a dedicated header root (`channel_root`) for full P2P consensus replay.
3. **STARK Soundness Target:** Currently 43 bits provable / 70 bits conjectured (see Section 2).
4. **Full Network Transport Hardening:** `proofcashd` P2P currently uses plain newline-delimited JSON TCP frames with host-key banning (`PeerBook`), without encrypted Noise transport or peer reputation persistence across restarts.
5. **External Audit:** No third-party cryptographic or systems security audit has been performed yet.
6. **Real Maintainer GPG Clearsigning:** `release/RELEASE_MANIFEST.asc` is honestly marked `UNSIGNED_PROTOTYPE_SNAPSHOT_PENDING_AUDIT_AND_GPG_CLEARSIGN`.

---

## 4. Offline Maintainer GPG Clearsigning Procedure (Final Release Only)

Run strictly on an offline/air-gapped machine holding the real maintainer PGP private key (never share private keys with CI or agents):

```bash
gpg --armor --detach-sign release/SHA256SUMS.txt
gpg --clearsign --output release/RELEASE_MANIFEST.asc release/RELEASE_MANIFEST.txt
gpg --armor --export <YOUR_KEY_FINGERPRINT> > release/ren_ishida_key.asc
gpg --verify release/RELEASE_MANIFEST.asc
```

Then publish the signed manifest alongside the reproducible CI binaries generated by `.github/workflows/release.yml`.

---

## 5. Reproducing Verification Locally

```bash
# Rust workspace (8 crates, offline-ready)
cd proofcash && cargo test --workspace

# WASM browser prover (424 KB release binary)
cargo build -p proofcash-wasm --target wasm32-unknown-unknown --release

# Formal Lean 4.11 theorems
cd proofcash/formal/proofcash-verify && lake build

# Security & release verification scripts
python proofcash_sim/audit_purity.py
python proofcash_sim/test_post_quantum_hardening.py
python proofcash_sim/verify_release.py
python -m unittest discover -s agent_proofcash/tests -v
```
