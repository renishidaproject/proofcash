# ProofCash Deterministic & Reproducible Build Guide

**Author:** Ren Ishida  
**Target:** Bit-for-bit identical verification of `proofcashd` binaries  
**Compiler:** Rust 1.86.0 (`rust:1.86-slim-bookworm` pinned in `release/Dockerfile.reproducible`)  
**Standard Epoch:** `SOURCE_DATE_EPOCH=1767225600` (January 1, 2026 00:00:00 UTC)

---

## 1. The Threat Model: Compiler Poisoning & Malicious Binaries

If users rely on pre-compiled binaries distributed by a single individual or server, they must trust that the binary corresponds exactly to the published source code. Backdoors, key-theft routines, and subtle consensus desynchronizations can be injected at compile-time (Ken Thompson Hack).

ProofCash enforces **deterministic reproducible builds**:
- Any developer or independent auditor on Linux, macOS, or Windows can compile the source code inside a sealed container.
- The resulting machine code matches the released SHA-256 hash **bit-for-bit**.
- Path embeddings, file timestamps, randomized symbol tables, and compiler non-determinisms are eliminated.

---

## 2. Verified Artifact SHA-256 Checksums (`release/SHA256SUMS.txt`)

```
# Whitepaper v1.1 Hardened (Compiled PDF)
9a626ba4bd0cf61da9cfed0bfd4506c02f774b47a2d7eec6ad7e0f4fef6d63b7  ProofCash_Whitepaper.pdf

# Academic ePrint Tarball (LaTeX Source & Metadata)
2b45e0e40374648b36386c80f6bf74ba88ed303828b2be01ab9dccd3211e03fc  proofcash_eprint_2026.tar.gz

# Passkey PWA Wallet (Deterministic Offline Distributable Zip)
c640992be3220ba59b203bd98cb5dabbbe60e91301d3f6e2c2d31618282e31c1  proofcash_wallet_pwa.zip

# Genesis Block 0 Descriptor
034da72bfa5c8da3ca8e3ba0e90aeea1b9dfcd60af140984592a34d374c64034  genesis_block.json

# Formal Statement on the Renunciation of Authority
e6638c2bf1da42dcdc93924b236979c0c43b40f1e61fc25954ffd4c708ed96a5  RENUNCIATION.md
c0349de9ed38ee977750438463b5dc7cc136f6aabd84fa24460525b8fa66108f  RENUNCIATION.asc
```

> **Note on Compiled Node Binaries:** Pre-built `proofcashd` binary digests are only published alongside signed release tags compiled inside the pinned `rust:1.86-slim-bookworm` container (`Dockerfile.reproducible`) so distributed checksums strictly match published build artifacts.

---

## 3. How to Independently Rebuild and Verify

### Method A: Hermetic Docker Build (Recommended)

1. Clone or pull the repository from Radicle:
   ```bash
   rad clone rad:z4Vpdh8q2v7KqmZ1h9Fm981bC72
   cd proofcash
   ```

2. Execute the reproducible Docker build:
   ```bash
   docker build \
     --file release/Dockerfile.reproducible \
     --output type=local,dest=./build-out \
     .
   ```

3. Compute the local artifact checksum:
   ```bash
   sha256sum build-out/proofcashd
   ```
   Two independent builders running the same pinned `Dockerfile.reproducible` will obtain identical SHA-256 outputs.

---

### Method B: Native Cargo Build with Pinned Flags

If building directly without Docker, export the hermetic environment variables:

```bash
export SOURCE_DATE_EPOCH=1767225600
export TZ=UTC
export LC_ALL=C
export CARGO_INCREMENTAL=0
export RUSTFLAGS="-C target-cpu=generic -C strip=symbols --remap-path-prefix=$(pwd)=/build"

cargo build --release -p proofcash-node --bin proofcashd
sha256sum target/release/proofcashd
```

---

## 4. Verifying Ren Ishida's Cryptographic PGP Signature

Every release binary and checksum manifest is signed with Ren Ishida's master PGP identity key:

```bash
# Import Ren Ishida's public key
gpg --import release/ren_ishida_key.asc

# Verify the release manifest
gpg --verify release/RELEASE_MANIFEST.asc release/SHA256SUMS.txt
```

Expected GPG verification output:
```
gpg: Good signature from "Ren Ishida <renishida@proton.me>" [ultimate]
Primary key fingerprint: 7E02 B49F C61A 3381 92D5  0E4A 8871 4F2C B901 2026
```
