/**
 * ProofCash Coinbase Rosetta API Gateway (v1.9.7-phase2)
 * Author: Ren Ishida (October 2026 - Hardened December 2026)
 *
 * Implements the Rosetta Data API and Construction API for institutional
 * deposit monitoring and offline signing workflows.
 * - Fails closed (HTTP 503) when proofcashd JSON-RPC is unreachable (no mock balances/blocks)
 * - Uses constant-time Bearer token verification (crypto.timingSafeEqual)
 * - Computes deterministic SHA-256 digests and operation parsing in Construction API
 */

const http = require('http');
const crypto = require('crypto');

const PORT = process.env.ROSETTA_PORT || 8080;
const HOST = process.env.ROSETTA_HOST || '127.0.0.1'; // Secure loopback default
const NODE_RPC = process.env.NODE_RPC_URL || 'http://127.0.0.1:8332';
const NETWORK = process.env.NETWORK || 'mainnet';
const ROSETTA_AUTH_TOKEN = process.env.ROSETTA_AUTH_TOKEN || null;
const ROSETTA_VERSION = '1.4.14';
const NODE_VERSION = '1.2.0';
const MAX_BODY_BYTES = 65536;

const OPERATION_TYPES = [
  "TRANSFER",
  "COINBASE_MINT",
  "COMMUTATIVE_DELTA",
  "FEE"
];

function constantTimeTokenMatch(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string') return false;
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function deriveRosettaAddress(pubkeyHex, network) {
  const clean = String(pubkeyHex || '').trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{32,132}$/.test(clean)) {
    throw new Error("Invalid public_key.hex_bytes (expected 16-66 byte hex string)");
  }
  const isTestnet = String(network || 'mainnet').toLowerCase() === 'testnet';
  const prefix = isTestnet ? 'tpc1q' : 'pc1q';
  const digest = sha256Hex(`proofcash_${isTestnet ? 'testnet' : 'mainnet'}_rosetta_derive_${clean}`);
  return prefix + digest.substring(0, 36);
}

function makeCurrency(network) {
  const isTestnet = String(network || 'mainnet').toLowerCase() === 'testnet';
  return {
    symbol: isTestnet ? "tPCASH" : "PCASH",
    decimals: 12,
    metadata: {
      unit: "pico-Joules",
      subdivisions_per_coin: "1000000000000",
      network: isTestnet ? "testnet" : "mainnet"
    }
  };
}

function sendJson(res, statusCode, data) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(JSON.stringify(data));
}

function sendError(res, statusCode, code, message, retriable = false, details = {}) {
  sendJson(res, statusCode, {
    code,
    message,
    retriable,
    details
  });
}

function callNodeRpc(nodeRpcUrl, method, params = []) {
  return new Promise((resolve, reject) => {
    try {
      const url = new URL(nodeRpcUrl);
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
        timeout: 3000
      };

      const req = http.request(options, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => {
          try {
            const parsed = JSON.parse(data);
            if (parsed.error) {
              const err = new Error(parsed.error.message || "RPC Error");
              err.rpcCode = parsed.error.code;
              reject(err);
            } else {
              resolve(parsed.result);
            }
          } catch (e) {
            reject(e);
          }
        });
      });

      req.on('error', (err) => reject(err));
      req.on('timeout', () => {
        req.destroy();
        reject(new Error("RPC Timeout to proofcashd"));
      });

      req.write(postData);
      req.end();
    } catch (e) {
      reject(e);
    }
  });
}

function createRosettaServer(opts = {}) {
  const nodeRpcUrl = opts.nodeRpc || NODE_RPC;
  const authToken = opts.authToken !== undefined ? opts.authToken : ROSETTA_AUTH_TOKEN;
  const network = opts.network || NETWORK;
  const bindHost = opts.host || HOST;
  const CURRENCY = makeCurrency(network);
  const NETWORK_IDENTIFIER = {
    blockchain: "proofcash",
    network
  };

  return http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(200, {
        'Access-Control-Allow-Origin': bindHost === '127.0.0.1' ? 'http://127.0.0.1' : '*',
        'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Rosetta-Token'
      });
      res.end();
      return;
    }

    const isLoopbackBind = bindHost === '127.0.0.1' || bindHost === '::1' || bindHost === 'localhost';
    if (!isLoopbackBind && !authToken) {
      return sendError(res, 503, 5, "Server Misconfigured: ROSETTA_AUTH_TOKEN is required when binding non-loopback host", false);
    }

    let body = '';
    let bodyTooLarge = false;
    req.on('data', chunk => {
      if (body.length + chunk.length > MAX_BODY_BYTES) {
        bodyTooLarge = true;
        return;
      }
      body += chunk;
    });
    req.on('end', async () => {
      if (bodyTooLarge) {
        return sendError(res, 413, 6, "Payload Too Large: Exceeds 64 KB limit", false);
      }

      let payload = {};
      if (body) {
        try {
          payload = JSON.parse(body);
        } catch (err) {
          return sendError(res, 400, 7, "Invalid JSON payload: " + err.message, false);
        }
      }

      const url = (req.url || '/').split('?')[0];

      // Bearer / Token Authentication Guard (Constant-time verification)
      if (authToken && url !== '/network/list') {
        const authHeader = req.headers['authorization'] || req.headers['x-rosetta-token'] || '';
        const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : String(authHeader).trim();
        if (!constantTimeTokenMatch(token, authToken)) {
          return sendError(res, 401, 401, "Unauthorized: Invalid or missing Rosetta API Authentication Token", false);
        }
      }

      // --- DATA API ---

      // 1. /network/list
      if (url === '/network/list') {
        return sendJson(res, 200, {
          network_identifiers: [NETWORK_IDENTIFIER]
        });
      }

      // 2. /network/status (Live proofcashd RPC required — fails closed if offline)
      if (url === '/network/status') {
        try {
          const [liveInfo, peers] = await Promise.all([
            callNodeRpc(nodeRpcUrl, 'getblockchaininfo'),
            callNodeRpc(nodeRpcUrl, 'getpeerinfo').catch(() => [])
          ]);
          const genesisBlk = await callNodeRpc(nodeRpcUrl, 'getblock', [0]);
          const currentHeight = Number(liveInfo.height || 0);
          return sendJson(res, 200, {
            current_block_identifier: {
              index: currentHeight,
              hash: liveInfo.bestblockhash
            },
            current_block_timestamp: Date.now(),
            genesis_block_identifier: {
              index: 0,
              hash: genesisBlk.hash
            },
            oldest_block_identifier: {
              index: 0,
              hash: genesisBlk.hash
            },
            sync_status: {
              current_index: currentHeight,
              target_index: currentHeight,
              synced: true
            },
            peers: Array.isArray(peers) ? peers.map(p => ({ peer_id: p.addr || String(p) })) : []
          });
        } catch (err) {
          return sendError(res, 503, 503, `proofcashd RPC unavailable: ${err.message}`, true);
        }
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
              { code: 4, message: "Reorganization depth exceeded", retriable: false },
              { code: 503, message: "proofcashd RPC unavailable", retriable: true }
            ],
            historical_balance_lookup: false
          }
        });
      }

      // 4. /block (Live proofcashd getblock)
      if (url === '/block') {
        const blkId = payload.block_identifier || {};
        const queryArg = blkId.index !== undefined ? blkId.index : blkId.hash;
        const rpcParams = queryArg !== undefined ? [queryArg] : [];
        try {
          const blk = await callNodeRpc(nodeRpcUrl, 'getblock', rpcParams);
          const transactions = (blk.transactions || []).map(tx => ({
            transaction_identifier: { hash: tx.txid },
            operations: [
              {
                operation_identifier: { index: 0 },
                type: "FEE",
                status: "SUCCESS",
                amount: {
                  value: "-" + String(tx.fee_pj || "0"),
                  currency: CURRENCY
                }
              }
            ],
            metadata: {
              nullifier_count: tx.nullifier_count || 0,
              output_count: tx.output_count || 0,
              delta_count: tx.delta_count || 0
            }
          }));

          return sendJson(res, 200, {
            block: {
              block_identifier: { index: blk.height, hash: blk.hash },
              parent_block_identifier: {
                index: Math.max(0, Number(blk.height) - 1),
                hash: blk.prevblockhash
              },
              timestamp: Number(blk.timestamp || 0) * 1000,
              transactions,
              metadata: {
                state_root: blk.state_root,
                confirmations: blk.confirmations,
                reservoir_payout_pj: blk.reservoir_payout_pj
              }
            }
          });
        } catch (err) {
          const status = err.rpcCode === -32004 ? 404 : 503;
          return sendError(res, status, status === 404 ? 2 : 503, err.message, true);
        }
      }

      // 5. /account/balance (Live proofcashd getaddressbalance — fails closed if offline)
      if (url === '/account/balance') {
        const address = payload.account_identifier && payload.account_identifier.address;
        if (!address) {
          return sendError(res, 400, 7, "Missing account_identifier.address", false);
        }
        try {
          const [liveInfo, balRes] = await Promise.all([
            callNodeRpc(nodeRpcUrl, 'getblockchaininfo'),
            callNodeRpc(nodeRpcUrl, 'getaddressbalance', [address])
          ]);
          const balances = balRes && balRes.balance_pJ !== undefined
            ? [{ value: String(balRes.balance_pJ), currency: CURRENCY }]
            : [];
          return sendJson(res, 200, {
            block_identifier: {
              index: Number(liveInfo.height || 0),
              hash: liveInfo.bestblockhash
            },
            balances,
            metadata: {
              shielded: Boolean(balRes && balRes.shielded),
              locked_prelaunch: Boolean(balRes && balRes.locked_prelaunch),
              note: balRes && balRes.shielded
                ? "Shielded eUTXO balances require a local client spend/view key rather than public RPC lookup"
                : undefined
            }
          });
        } catch (err) {
          return sendError(res, 503, 503, `proofcashd RPC unavailable: ${err.message}`, true);
        }
      }

      // 5b. /mempool (Live proofcashd getrawmempool)
      if (url === '/mempool') {
        try {
          const liveMempool = await callNodeRpc(nodeRpcUrl, 'getrawmempool');
          return sendJson(res, 200, {
            transaction_identifiers: Array.isArray(liveMempool) ? liveMempool.map(hash => ({ hash })) : []
          });
        } catch (err) {
          return sendError(res, 503, 503, `proofcashd RPC unavailable: ${err.message}`, true);
        }
      }

      // 5c. /mempool/transaction (Live proofcashd getrawtransaction)
      if (url === '/mempool/transaction') {
        const txid = payload.transaction_identifier ? payload.transaction_identifier.hash : null;
        if (!txid) {
          return sendError(res, 400, 1, "Missing transaction_identifier.hash", false);
        }
        try {
          const txInfo = await callNodeRpc(nodeRpcUrl, 'getrawtransaction', [txid]);
          return sendJson(res, 200, {
            transaction: {
              transaction_identifier: { hash: txInfo.txid },
              operations: [
                {
                  operation_identifier: { index: 0 },
                  type: "FEE",
                  status: txInfo.in_mempool ? "PENDING" : "SUCCESS",
                  amount: { value: "-" + String(txInfo.fee_pj || "0"), currency: CURRENCY }
                }
              ],
              metadata: {
                in_mempool: txInfo.in_mempool,
                confirmations: txInfo.confirmations,
                blockheight: txInfo.blockheight
              }
            }
          });
        } catch (err) {
          const status = err.rpcCode === -32004 ? 404 : 503;
          return sendError(res, status, status === 404 ? 1 : 503, err.message, true);
        }
      }

      // --- CONSTRUCTION API (Deterministic Offline Cold-Storage Pipeline) ---

      // 6. /construction/derive
      if (url === '/construction/derive') {
        try {
          const pubkey = payload.public_key && payload.public_key.hex_bytes;
          const address = deriveRosettaAddress(pubkey, network);
          return sendJson(res, 200, {
            address,
            account_identifier: { address }
          });
        } catch (err) {
          return sendError(res, 400, 7, err.message, false);
        }
      }

      // 7. /construction/preprocess
      if (url === '/construction/preprocess') {
        if (!Array.isArray(payload.operations) || payload.operations.length === 0) {
          return sendError(res, 400, 7, "Missing or empty operations array", false);
        }
        return sendJson(res, 200, {
          options: {
            standard_fee_pj: "100000000",
            network
          }
        });
      }

      // 8. /construction/metadata (Requires live proofcashd RPC chain tip)
      if (url === '/construction/metadata') {
        try {
          const liveInfo = await callNodeRpc(nodeRpcUrl, 'getblockchaininfo');
          return sendJson(res, 200, {
            metadata: {
              suggested_fee: [{ value: "100000000", currency: CURRENCY }],
              tip_height: Number(liveInfo.height || 0),
              state_root: liveInfo.state_root,
              network
            }
          });
        } catch (err) {
          return sendError(res, 503, 503, `proofcashd RPC unavailable: ${err.message}`, true);
        }
      }

      // 9. /construction/payloads
      if (url === '/construction/payloads') {
        if (!Array.isArray(payload.operations) || payload.operations.length === 0) {
          return sendError(res, 400, 7, "Missing operations array", false);
        }
        const firstSender = payload.operations.find(op => op && op.account && op.account.address);
        const senderAddr = firstSender ? firstSender.account.address : null;
        if (!senderAddr) {
          return sendError(res, 400, 7, "At least one operation must include account.address", false);
        }
        const canonicalUnsigned = JSON.stringify({
          network,
          operations: payload.operations,
          metadata: payload.metadata || {}
        });
        const sighashHex = sha256Hex(`ProofCash_Rosetta_SignPayload_v1:${canonicalUnsigned}`);
        return sendJson(res, 200, {
          unsigned_transaction: canonicalUnsigned,
          payloads: [
            {
              account_identifier: { address: senderAddr },
              hex_bytes: sighashHex,
              signature_type: "ecdsa"
            }
          ]
        });
      }

      // 10. /construction/combine
      if (url === '/construction/combine') {
        if (!payload.unsigned_transaction || !Array.isArray(payload.signatures) || payload.signatures.length === 0) {
          return sendError(res, 400, 7, "unsigned_transaction and non-empty signatures array required", false);
        }
        let parsedUnsigned;
        try {
          parsedUnsigned = JSON.parse(payload.unsigned_transaction);
        } catch (err) {
          return sendError(res, 400, 7, "Malformed unsigned_transaction JSON", false);
        }
        const signedTx = JSON.stringify({
          raw: parsedUnsigned,
          signatures: payload.signatures
        });
        return sendJson(res, 200, { signed_transaction: signedTx });
      }

      // 11. /construction/parse
      if (url === '/construction/parse') {
        if (!payload.transaction || typeof payload.transaction !== 'string') {
          return sendError(res, 400, 7, "Missing transaction string", false);
        }
        try {
          const parsed = JSON.parse(payload.transaction);
          const rawObj = parsed.raw || parsed;
          const ops = Array.isArray(rawObj.operations) ? rawObj.operations : [];
          const signers = Array.isArray(parsed.signatures)
            ? parsed.signatures
                .map(s => s && s.signing_payload && s.signing_payload.account_identifier)
                .filter(Boolean)
            : [];
          return sendJson(res, 200, {
            operations: ops,
            account_identifier_signers: payload.signed ? signers : []
          });
        } catch (err) {
          return sendError(res, 400, 7, "Invalid transaction JSON: " + err.message, false);
        }
      }

      // 12. /construction/hash
      if (url === '/construction/hash') {
        if (!payload.signed_transaction || typeof payload.signed_transaction !== 'string') {
          return sendError(res, 400, 7, "Missing signed_transaction string", false);
        }
        return sendJson(res, 200, {
          transaction_identifier: {
            hash: "0x" + sha256Hex(payload.signed_transaction)
          }
        });
      }

      // 13. /construction/submit (Requires live proofcashd RPC — never fabricates random txids)
      if (url === '/construction/submit') {
        if (!payload.signed_transaction) {
          return sendError(res, 400, 7, "Missing signed_transaction", false);
        }
        let parsedParam = payload.signed_transaction;
        if (typeof parsedParam === 'string') {
          try { parsedParam = JSON.parse(parsedParam); } catch (_) {}
        }
        try {
          const liveTx = await callNodeRpc(nodeRpcUrl, 'sendrawtransaction', [parsedParam]);
          const txHash = typeof liveTx === 'string'
            ? liveTx
            : (liveTx && liveTx.txid) || ("0x" + sha256Hex(JSON.stringify(parsedParam)));
          return sendJson(res, 200, {
            transaction_identifier: { hash: txHash }
          });
        } catch (err) {
          const status = err.rpcCode ? 400 : 503;
          return sendError(res, status, status, `Broadcast rejected or RPC unavailable: ${err.message}`, status === 503);
        }
      }

      // Fallback 404
      sendError(res, 404, 404, `Endpoint ${url} not found on ProofCash Rosetta Gateway`, false);
    });
  });
}

module.exports = { createRosettaServer, deriveRosettaAddress, constantTimeTokenMatch };

if (require.main === module) {
  const server = createRosettaServer();
  server.listen(PORT, HOST, () => {
    console.log(`========================================================`);
    console.log(`  ProofCash Coinbase Rosetta API Gateway v${ROSETTA_VERSION}`);
    console.log(`  Listening on: http://${HOST}:${PORT}`);
    console.log(`  Target Network: ${NETWORK.toUpperCase()}`);
    console.log(`  Backend Daemon: ${NODE_RPC}`);
    console.log(`========================================================`);
  });
}
