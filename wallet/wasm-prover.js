/**
 * ProofCash Browser / WASM Client Prover Bridge (`proofcash_wasm.wasm`)
 *
 * Wraps the zero-dependency C-ABI exported by `crates/proofcash-wasm` via
 * `WebAssembly.instantiate`. Never fabricates or stubs STARK proofs: if
 * `proofcash_wasm.wasm` has not been loaded yet, `isReady()` returns `false`
 * and `proveSpendTx()` throws explicitly so callers fall back honestly.
 */

class ProofCashWasmProver {
  constructor(wasmUrl = './proofcash_wasm.wasm') {
    this.wasmUrl = wasmUrl;
    this.instance = null;
    this.memory = null;
    this.encoder = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;
    this.decoder = typeof TextDecoder !== 'undefined' ? new TextDecoder('utf-8') : null;
    this.loadError = null;
  }

  isReady() {
    return !!(this.instance && this.instance.exports && this.memory);
  }

  /**
   * Loads and instantiates `proofcash_wasm.wasm` from URL or raw ArrayBuffer/Uint8Array.
   * Returns `true` if loaded cleanly, `false` otherwise (preserving `this.loadError`).
   */
  async load(source = null) {
    try {
      if (typeof WebAssembly === 'undefined') {
        this.loadError = 'WebAssembly runtime unavailable';
        return false;
      }
      let bytes;
      if (source instanceof ArrayBuffer) {
        bytes = new Uint8Array(source);
      } else if (source instanceof Uint8Array) {
        bytes = source;
      } else {
        const url = typeof source === 'string' ? source : this.wasmUrl;
        const resp = await fetch(url, { cache: 'no-store' });
        if (!resp.ok) {
          this.loadError = `WASM binary not found at ${url} (HTTP ${resp.status})`;
          return false;
        }
        bytes = new Uint8Array(await resp.arrayBuffer());
      }
      const imports = {
        env: {
          pcash_host_random: (ptr, len) => {
            if (!this.memory || typeof crypto === 'undefined' || typeof crypto.getRandomValues !== 'function') {
              return -1;
            }
            const view = new Uint8Array(this.memory.buffer, ptr, len);
            crypto.getRandomValues(view);
            return 0;
          }
        }
      };
      const { instance } = await WebAssembly.instantiate(bytes, imports);
      this.instance = instance;
      this.memory = instance.exports.memory || null;
      if (!this.memory || typeof instance.exports.pcash_prove_spend_tx !== 'function') {
        this.instance = null;
        this.memory = null;
        this.loadError = 'WASM module missing required proofcash-wasm C-ABI exports';
        return false;
      }
      this.loadError = null;
      return true;
    } catch (err) {
      this.instance = null;
      this.memory = null;
      this.loadError = err ? String(err.message || err) : 'WASM instantiation failed';
      return false;
    }
  }

  _readBytes(ptr, len) {
    const view = new Uint8Array(this.memory.buffer, ptr, len);
    return this.decoder.decode(view.slice());
  }

  _writeUtf8(str) {
    const bytes = this.encoder.encode(str);
    const ptr = this.instance.exports.pcash_alloc(bytes.length);
    new Uint8Array(this.memory.buffer, ptr, bytes.length).set(bytes);
    return { ptr, len: bytes.length };
  }

  /**
   * Proves a shielded spend request JSON into `{ txid_hex, nullifier_hex, leaf_commitment_hex, tx_b64, proof_bytes_len, verified_locally }`.
   */
  proveSpendTx(request) {
    if (!this.isReady()) {
      throw new Error(`WASM_NOT_LOADED: ${this.loadError || 'proofcash_wasm.wasm not loaded'}`);
    }
    const { ptr, len } = this._writeUtf8(JSON.stringify(request));
    let outLen = 0;
    try {
      outLen = this.instance.exports.pcash_prove_spend_tx(ptr, len);
    } finally {
      this.instance.exports.pcash_free(ptr, len);
    }
    if (!outLen) {
      const errPtr = this.instance.exports.pcash_last_error_ptr();
      const errLen = this.instance.exports.pcash_last_error_len();
      const errMsg = errLen > 0 ? this._readBytes(errPtr, errLen) : 'ERR_WASM_PROVE_FAILED';
      throw new Error(errMsg);
    }
    const resPtr = this.instance.exports.pcash_last_result_ptr();
    return JSON.parse(this._readBytes(resPtr, outLen));
  }

  /**
   * Verifies a `b64:`-framed binary `Transaction` directly in WASM.
   */
  verifySpendTx(txB64) {
    if (!this.isReady()) {
      throw new Error(`WASM_NOT_LOADED: ${this.loadError || 'proofcash_wasm.wasm not loaded'}`);
    }
    const { ptr, len } = this._writeUtf8(String(txB64 || ''));
    let outLen = 0;
    try {
      outLen = this.instance.exports.pcash_verify_spend_tx(ptr, len);
    } finally {
      this.instance.exports.pcash_free(ptr, len);
    }
    const resPtr = this.instance.exports.pcash_last_result_ptr();
    return JSON.parse(this._readBytes(resPtr, outLen));
  }
}

if (typeof window !== 'undefined') {
  window.ProofCashWasmProver = ProofCashWasmProver;
}
if (typeof module !== 'undefined' && module.exports) {
  module.exports = ProofCashWasmProver;
}
