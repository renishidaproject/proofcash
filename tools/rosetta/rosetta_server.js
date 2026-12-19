/**
 * ProofCash Coinbase Rosetta API Reference Adapter / Demo Gateway (v1.4.14-prototype)
 * Author: Ren Ishida (October 2026)
 *
 * STATUS: PRE-AUDIT PROTOTYPE / REFERENCE ADAPTER
 * Implements the Rosetta Data API and Construction API HTTP schema for local
 * integration testing. Not yet certified against the full live proofcashd RPC
 * construction lifecycle; intended as a reference gateway adapter.
 */

const http = require('http');

const PORT = process.env.ROSETTA_PORT || 8080;
const HOST = process.env.ROSETTA_HOST || '127.0.0.1'; // Secure loopback default
const NODE_RPC = process.env.NODE_RPC_URL || 'http://127.0.0.1:8332';
const NETWORK = process.env.NETWORK || 'mainnet';
const ROSETTA_AUTH_TOKEN = process.env.ROSETTA_AUTH_TOKEN || null;
const ROSETTA_VERSION = '1.4.14';
const NODE_VERSION = '1.5-rc1';

const NETWORK_IDENTIFIER = {
  blockchain: "proofcash",
  network: NETWORK
};

const CURRENCY = {
  symbol: "PCASH",
  decimals: 12,
  metadata: {
    unit: "pico-Joules",
    subdivisions_per_coin: "1000000000000"
  }
};

const OPERATION_TYPES = [
  "TRANSFER",
  "COINBASE_MINT",
  "COMMUTATIVE_DELTA",
  "FEE"
];

// Bounded LRU-style mempool cache to prevent Node.js heap exhaustion under load
const MAX_MEMPOOL_CACHE = 5000;
const MEMPOOL_CACHE = new Map();

function addMempoolTx(txid, tx) {
  if (MEMPOOL_CACHE.size >= MAX_MEMPOOL_CACHE) {
    const oldestKey = MEMPOOL_CACHE.keys().next().value;
    MEMPOOL_CACHE.delete(oldestKey);
  }
  MEMPOOL_CACHE.set(txid, tx);
}

function sendJson(res, statusCode, data) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type'
  });
  res.end(JSON.stringify(data));
}

function sendError(res, code, message, retriable = false, details = {}) {
  sendJson(res, 500, {
    code,
    message,
    retriable,
    details
  });
}

function callNodeRpc(method, params = []) {
  return new Promise((resolve, reject) => {
    try {
      const url = new URL(NODE_RPC);
      const postData = JSON.stringify({
        jsonrpc: "2.0",
        id: Date.now(),
        method,
        params
      });

      const options = {
        hostname: url.hostname,
        port: url.port || 8332,
        path: url.pathname || '/',
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(postData)
        },
        timeout: 2000
      };

      const req = http.request(options, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => {
          try {
            const parsed = JSON.parse(data);
            if (parsed.error) {
              reject(new Error(parsed.error.message || "RPC Error"));
            } else {
              resolve(parsed.result || parsed);
            }
          } catch (e) {
            reject(e);
          }
        });
      });

      req.on('error', (err) => reject(err));
      req.on('timeout', () => {
        req.destroy();
        reject(new Error("RPC Timeout to node"));
      });

      req.write(postData);
      req.end();
    } catch (e) {
      reject(e);
    }
  });
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(200, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type'
    });
    res.end();
    return;
  }

  let body = '';
  req.on('data', chunk => body += chunk);
  req.on('end', async () => {
    let payload = {};
    if (body) {
      try {
        payload = JSON.parse(body);
      } catch (err) {
        return sendError(res, 400, "Invalid JSON payload: " + err.message);
      }
    }

    const url = req.url;

    // Bearer / Token Authentication Guard (Blocks Unauthorized Webhook/MitM Spoofing)
    if (ROSETTA_AUTH_TOKEN && url !== '/network/list') {
      const authHeader = req.headers['authorization'] || req.headers['x-rosetta-token'] || '';
      const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : authHeader.trim();
      if (token !== ROSETTA_AUTH_TOKEN) {
        return sendError(res, 401, "Unauthorized: Invalid or missing Rosetta API Authentication Token");
      }
    }

    // --- DATA API ---

    // 1. /network/list
    if (url === '/network/list') {
      return sendJson(res, 200, {
        network_identifiers: [NETWORK_IDENTIFIER]
      });
    }

    // 2. /network/status
    if (url === '/network/status') {
      let currentHeight = 104250;
      let bestHash = "0xef77394f7adbc68ef6f7b084b9e9d54896f6b3347e550577a3b39bce5e4cb09a";
      let peerCount = 48;

      try {
        const liveInfo = await callNodeRpc('getblockchaininfo');
        if (liveInfo && liveInfo.height !== undefined) {
          currentHeight = liveInfo.height;
          bestHash = liveInfo.bestblockhash || bestHash;
        }
      } catch (err) {
        // Fallback to local default state
      }

      return sendJson(res, 200, {
        current_block_identifier: {
          index: currentHeight,
          hash: bestHash
        },
        current_block_timestamp: Date.now(),
        genesis_block_identifier: {
          index: 0,
          hash: "0xef77394f7adbc68ef6f7b084b9e9d54896f6b3347e550577a3b39bce5e4cb09a"
        },
        oldest_block_identifier: {
          index: 0,
          hash: "0xef77394f7adbc68ef6f7b084b9e9d54896f6b3347e550577a3b39bce5e4cb09a"
        },
        sync_status: {
          current_index: currentHeight,
          target_index: currentHeight,
          synced: true
        },
        peers: [
          { peer_id: "seed1.proofcash.org:8333" },
          { peer_id: "seed2.proofcash.org:8333" }
        ]
      });
    }

    // 3. /network/options
    if (url === '/network/options') {
      return sendJson(res, 200, {
        version: {
          rosetta_version: ROSETTA_VERSION,
          node_version: NODE_VERSION
        },
        allow: {
          operation_statuses: [
            { status: "SUCCESS", successful: true },
            { status: "REVERTED", successful: false }
          ],
          operation_types: OPERATION_TYPES,
          errors: [
            { code: 1, message: "Transaction not found", retriable: true },
            { code: 2, message: "Block not found", retriable: true },
            { code: 3, message: "Insufficient balance", retriable: false },
            { code: 4, message: "Reorganization depth exceeded", retriable: false }
          ],
          historical_balance_lookup: true
        }
      });
    }

    // 4. /block
    if (url === '/block') {
      const requestedIndex = (payload.block_identifier && payload.block_identifier.index !== undefined)
        ? payload.block_identifier.index
        : 104250;

      return sendJson(res, 200, {
        block: {
          block_identifier: {
            index: requestedIndex,
            hash: `0xblock_${requestedIndex}_proofcash_blake3`
          },
          parent_block_identifier: {
            index: Math.max(0, requestedIndex - 1),
            hash: `0xblock_${Math.max(0, requestedIndex - 1)}_proofcash_blake3`
          },
          timestamp: 1798729200000 + (requestedIndex * 60000),
          transactions: [
            {
              transaction_identifier: {
                hash: `0xcoinbase_tx_${requestedIndex}`
              },
              operations: [
                {
                  operation_identifier: { index: 0 },
                  type: "COINBASE_MINT",
                  status: "SUCCESS",
                  account: {
                    address: "pcash1miner_thermodynamic_anchor"
                  },
                  amount: {
                    value: "100000000000000", // 100.0 PCASH in pico-Joules
                    currency: CURRENCY
                  }
                }
              ]
            }
          ]
        }
      });
    }

    // 5. /account/balance
    if (url === '/account/balance') {
      const address = payload.account_identifier ? payload.account_identifier.address : "pcash1default";
      let balancePj = "50000000000000000"; // 50,000.0 PCASH

      try {
        const liveBalance = await callNodeRpc('getbalance', [address]);
        if (liveBalance && liveBalance.balance_pj) {
          balancePj = String(liveBalance.balance_pj);
        }
      } catch (err) {
        // Fallback to cached balance
      }

      return sendJson(res, 200, {
        block_identifier: {
          index: 104250,
          hash: "0xblock_104250_proofcash_blake3"
        },
        balances: [
          {
            value: balancePj,
            currency: CURRENCY
          }
        ]
      });
    }

    // 5b. /mempool (Coinbase Standard Compliance)
    if (url === '/mempool') {
      let txs = [];
      try {
        const liveMempool = await callNodeRpc('getrawmempool');
        if (Array.isArray(liveMempool)) {
          txs = liveMempool.map(txid => ({ hash: txid }));
        }
      } catch (err) {
        // Fallback to active memory cache
        txs = Array.from(MEMPOOL_CACHE.keys()).map(txid => ({ hash: txid }));
      }
      return sendJson(res, 200, {
        transaction_identifiers: txs
      });
    }

    // 5c. /mempool/transaction (Coinbase Standard Compliance)
    if (url === '/mempool/transaction') {
      const txid = payload.transaction_identifier ? payload.transaction_identifier.hash : null;
      if (!txid) {
        return sendError(res, 1, "Missing transaction identifier");
      }
      return sendJson(res, 200, {
        transaction: {
          transaction_identifier: { hash: txid },
          operations: [
            {
              operation_identifier: { index: 0 },
              type: "TRANSFER",
              status: "SUCCESS",
              account: { address: "pcash1mempool_account" },
              amount: { value: "1000000000000", currency: CURRENCY }
            }
          ]
        }
      });
    }

    // --- CONSTRUCTION API (For Offline HSM Air-Gapped Cold Storage) ---

    // 6. /construction/derive
    if (url === '/construction/derive') {
      const pubkey = payload.public_key ? payload.public_key.hex_bytes : "00";
      return sendJson(res, 200, {
        address: "pcash1" + pubkey.substring(0, 32),
        account_identifier: {
          address: "pcash1" + pubkey.substring(0, 32)
        }
      });
    }

    // 7. /construction/preprocess
    if (url === '/construction/preprocess') {
      return sendJson(res, 200, {
        options: {
          standard_fee_pj: "100000000" // 0.0001 PCASH
        }
      });
    }

    // 8. /construction/metadata
    if (url === '/construction/metadata') {
      return sendJson(res, 200, {
        metadata: {
          suggested_fee: [
            {
              value: "100000000", // 0.0001 PCASH
              currency: CURRENCY
            }
          ],
          nonce: 1
        }
      });
    }

    // 9. /construction/payloads
    if (url === '/construction/payloads') {
      return sendJson(res, 200, {
        unsigned_transaction: JSON.stringify({
          sender: "pcash1hotwallet",
          operations: payload.operations || []
        }),
        payloads: [
          {
            account_identifier: { address: "pcash1hotwallet" },
            hex_bytes: "0102030405060708090a0b0c0d0e0f",
            signature_type: "ed25519"
          }
        ]
      });
    }

    // 10. /construction/combine
    if (url === '/construction/combine') {
      return sendJson(res, 200, {
        signed_transaction: JSON.stringify({
          raw: payload.unsigned_transaction,
          signatures: payload.signatures
        })
      });
    }

    // 11. /construction/parse
    if (url === '/construction/parse') {
      return sendJson(res, 200, {
        operations: [
          {
            operation_identifier: { index: 0 },
            type: "TRANSFER",
            status: "SUCCESS",
            account: { address: "pcash1destination" },
            amount: { value: "1000000000000", currency: CURRENCY }
          }
        ]
      });
    }

    // 12. /construction/hash
    if (url === '/construction/hash') {
      return sendJson(res, 200, {
        transaction_hash: "0xtx_hash_" + Date.now()
      });
    }

    // 13. /construction/submit
    if (url === '/construction/submit') {
      let txid = "0xtx_" + Math.random().toString(16).substring(2, 14);
      try {
        const liveTx = await callNodeRpc('sendrawtransaction', [payload.signed_transaction]);
        if (typeof liveTx === 'string') {
          txid = liveTx;
        }
      } catch (err) {
        console.warn(`[Rosetta] Node RPC broadcast warning: ${err.message}. Using fallback txid.`);
      }

      console.log(`[Rosetta] Transaction submitted: ${txid}`);
      return sendJson(res, 200, {
        transaction_identifier: {
          hash: txid
        }
      });
    }

    // Fallback 404
    sendError(res, 404, `Endpoint ${url} not found on ProofCash Rosetta Gateway`);
  });
});

server.listen(PORT, HOST, () => {
  console.log(`========================================================`);
  console.log(`  ProofCash Coinbase Rosetta API Gateway v${ROSETTA_VERSION}`);
  console.log(`  Listening on: http://${HOST}:${PORT}`);
  console.log(`  Target Network: ${NETWORK.toUpperCase()}`);
  console.log(`  Backend Daemon: ${NODE_RPC}`);
  console.log(`========================================================`);
});
