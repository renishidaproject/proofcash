/**
 * ProofCash Zero-Knowledge Edge Relay Worker v1.2 (Hardened)
 * High-performance P2P WebSocket pub/sub router deployed on Cloudflare Workers edge.
 * 
 * Free Tier Compatible (100k requests/day, WebSockets included, $0/month).
 * Hardened against:
 * - Zero-Confirmation Webhook Spoofing (Mandatory consensus disclaimers & structure validation)
 * - Backlog Flooding / DoS (Sliding-window per-IP rate limiting)
 * - HMAC Signature verification for authenticated node publishers (optional via RELAY_SECRET)
 * 
 * Author: Ren Ishida (October 2026 - Hardened November 2026)
 */

// In-memory registry of active WebSockets and their subscribed topics
const sockets = new Map(); // ws -> Set of topics
const topicSubscribers = new Map(); // topic -> Set of ws
const messageBacklog = []; // Circular buffer of last 50 transactions for catching up
const MAX_PAYLOAD_BYTES = 65536; // Strict 64 KB DoS / Flood protection cap

// Sliding-window IP Rate Limiter (Max 60 broadcasts per minute per IP)
const ipRateLimits = new Map();
const RATE_LIMIT_WINDOW_MS = 60000;
const MAX_REQUESTS_PER_WINDOW = 60;

function checkRateLimit(ip) {
  const now = Date.now();
  const record = ipRateLimits.get(ip) || { count: 0, resetAt: now + RATE_LIMIT_WINDOW_MS };
  if (now > record.resetAt) {
    record.count = 1;
    record.resetAt = now + RATE_LIMIT_WINDOW_MS;
  } else {
    record.count += 1;
  }
  ipRateLimits.set(ip, record);
  return record.count <= MAX_REQUESTS_PER_WINDOW;
}

// Convert hex string to Uint8Array
function hexToBytes(hex) {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    bytes[i / 2] = parseInt(clean.substring(i, i + 2), 16);
  }
  return bytes;
}

function validateRelayPacket(packet) {
  if (!packet || typeof packet !== 'object') {
    return 'Packet must be a JSON object';
  }
  if (packet.type === 'PCASH_TRANSFER') {
    if (!packet.txid || !packet.recipient || !packet.network) {
      return 'Missing required transfer fields (txid, recipient, network)';
    }
    const net = String(packet.network).toLowerCase();
    if (net !== 'mainnet' && net !== 'testnet') {
      return 'Invalid network identifier';
    }
    const expectedPrefix = net === 'testnet' ? 'tpc1q' : 'pc1q';
    if (!String(packet.recipient).trim().startsWith(expectedPrefix)) {
      return `Recipient address prefix mismatch for ${net}`;
    }
    if (!packet.wotsSignature || !packet.pqAuthRoot) {
      return 'Unsigned transfer packet rejected: WOTS+ signature and pqAuthRoot required';
    }
  }
  return null;
}

function sanitizeAndTagPacket(packet) {
  if (typeof packet === 'object' && packet !== null) {
    delete packet._security;
    delete packet._relay_security;
    packet._relay_security = {
      mempool_verified: false,
      l1_finalized: false,
      commit_shield_active: Boolean(packet.zk_proof?.commitRevealHash || packet.commitRevealHash),
      security_notice: "UNFINALIZED_GOSSIP: Do not release fiat or goods without on-chain recursive STARK verification (k >= 32 blocks)."
    };
  }
  return packet;
}

// Optional HMAC-SHA256 signature verification
async function verifyHmac(secret, payload, signatureHex) {
  try {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
      'raw',
      enc.encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const sigBytes = hexToBytes(signatureHex);
    return await crypto.subtle.verify('HMAC', key, sigBytes, enc.encode(payload));
  } catch (e) {
    return false;
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // Security & CORS Headers for encrypted browser transport
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Upgrade, X-ProofCash-Signature, X-Lease-Token',
      'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
      'X-Content-Type-Options': 'nosniff'
    };

    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    const clientIp = request.headers.get('cf-connecting-ip') || '127.0.0.1';

    // Route 1: Health & Stats check
    if (url.pathname === '/' || url.pathname === '/health') {
      return new Response(JSON.stringify({
        status: 'online',
        service: 'ProofCash Edge Mesh Relay (Hardened)',
        version: '1.2.0',
        activeSockets: sockets.size,
        activeTopics: topicSubscribers.size,
        maxPayloadBytes: MAX_PAYLOAD_BYTES,
        rateLimitPerMinute: MAX_REQUESTS_PER_WINDOW,
        timestamp: Date.now()
      }), {
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // Route 2: HTTP POST Broadcast Fallback
    if (url.pathname === '/broadcast' || url.pathname === '/publish') {
      if (request.method !== 'POST') {
        return new Response('Method Not Allowed', { status: 405, headers: corsHeaders });
      }

      // 1. Rate limiting guard against flood DoS
      if (!checkRateLimit(clientIp)) {
        return new Response(JSON.stringify({
          error: 'Rate Limit Exceeded: Maximum 60 broadcasts per minute per IP.',
          retryAfterSeconds: 60
        }), {
          status: 429,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

      // 2. Strict 64 KB Payload Limit
      const contentLength = request.headers.get('content-length');
      if (contentLength && parseInt(contentLength, 10) > MAX_PAYLOAD_BYTES) {
        return new Response(JSON.stringify({ error: 'Payload Too Large: Maximum allowed packet size is 64 KB' }), {
          status: 413,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

      try {
        const rawBody = await request.text();
        if (rawBody.length > MAX_PAYLOAD_BYTES) {
          return new Response(JSON.stringify({ error: 'Payload Too Large: Maximum allowed packet size is 64 KB' }), {
            status: 413,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }

        // 3. Optional HMAC Signature Validation (if RELAY_SECRET is configured)
        if (env && env.RELAY_SECRET) {
          const sig = request.headers.get('X-ProofCash-Signature');
          if (!sig || !(await verifyHmac(env.RELAY_SECRET, rawBody, sig))) {
            return new Response(JSON.stringify({ error: 'Unauthorized: Invalid or missing X-ProofCash-Signature' }), {
              status: 401,
              headers: { ...corsHeaders, 'Content-Type': 'application/json' }
            });
          }
        }

        const body = JSON.parse(rawBody);
        const topic = body.topic || 'proofcash_settlement_mesh_v1';
        let packet = body.packet || body;

        const packetErr = validateRelayPacket(packet);
        if (packetErr) {
          return new Response(JSON.stringify({ error: `ERR_INVALID_PACKET: ${packetErr}` }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }

        // 4. Anti-Spoofing Tagging: Sanitize and mark relay broadcasts explicitly as unconfirmed gossip
        // Protects merchants and automated order systems from zero-confirmation fake payment spoofing
        packet = sanitizeAndTagPacket(packet);

        broadcastToTopic(topic, packet, null);
        recordBacklog(topic, packet);

        return new Response(JSON.stringify({ 
          success: true, 
          deliveredTo: getSubscriberCount(topic),
          timestamp: Date.now()
        }), {
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      } catch (err) {
        return new Response(JSON.stringify({ error: 'Malformed JSON payload: ' + err.message }), {
          status: 400,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }
    }

    // Route 3: Polling Backlog Catch-Up
    if (url.pathname === '/poll' || url.pathname === '/backlog') {
      const topic = url.searchParams.get('topic') || 'proofcash_settlement_mesh_v1';
      const since = parseInt(url.searchParams.get('since') || '0', 10);
      const matches = messageBacklog.filter(m => 
        (m.topic === topic || topic === 'all') && m.timestamp > since
      );
      return new Response(JSON.stringify({ transactions: matches.map(m => m.packet) }), {
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // Route 4: WebSocket Connection (/ws)
    if (url.pathname === '/ws') {
      const upgradeHeader = request.headers.get('Upgrade');
      if (!upgradeHeader || upgradeHeader.toLowerCase() !== 'websocket') {
        return new Response('Expected WebSocket upgrade', { status: 426, headers: corsHeaders });
      }

      const pair = new WebSocketPair();
      const client = pair[0];
      const server = pair[1];

      handleSession(server, url, clientIp);

      return new Response(null, {
        status: 101,
        webSocket: client,
        headers: corsHeaders
      });
    }

    return new Response('Not Found', { status: 404, headers: corsHeaders });
  }
};

function handleSession(server, url, clientIp) {
  server.accept();

  const userTopics = new Set();
  const initialTopic = url.searchParams.get('topic') || 'proofcash_settlement_mesh_v1';
  userTopics.add(initialTopic);
  addSubscriber(initialTopic, server);
  sockets.set(server, userTopics);

  // Send greeting
  try {
    server.send(JSON.stringify({
      event: 'connected',
      relay: 'proofcash-edge-relay-cf',
      subscribed: Array.from(userTopics),
      notice: 'UNFINALIZED_GOSSIP_FEED'
    }));
  } catch (e) {}

  server.addEventListener('message', (event) => {
    try {
      if (!checkRateLimit(clientIp)) {
        try {
          server.send(JSON.stringify({ event: 'error', error: 'Rate limit exceeded: 60 messages/minute cap' }));
        } catch (e) {}
        return;
      }

      // 64 KB Payload Limit Guard
      if (typeof event.data === 'string' && event.data.length > MAX_PAYLOAD_BYTES) {
        try {
          server.send(JSON.stringify({ event: 'error', error: 'Payload Too Large: Maximum allowed message size is 64 KB' }));
        } catch (e) {}
        return;
      }
      if (event.data instanceof ArrayBuffer && event.data.byteLength > MAX_PAYLOAD_BYTES) {
        return;
      }

      const msg = JSON.parse(event.data);

      if (msg.type === 'subscribe' && msg.topic) {
        userTopics.add(msg.topic);
        addSubscriber(msg.topic, server);
        server.send(JSON.stringify({ event: 'subscribed', topic: msg.topic }));
      } else if (msg.type === 'unsubscribe' && msg.topic) {
        userTopics.delete(msg.topic);
        removeSubscriber(msg.topic, server);
      } else if (msg.type === 'publish' || msg.type === 'PCASH_TRANSFER' || msg.txid) {
        const topic = msg.topic || initialTopic;
        let packet = msg.payload || msg;

        const packetErr = validateRelayPacket(packet);
        if (packetErr) {
          try {
            server.send(JSON.stringify({ event: 'error', error: `ERR_INVALID_PACKET: ${packetErr}` }));
          } catch (e) {}
          return;
        }

        // Anti-Spoofing Tagging
        packet = sanitizeAndTagPacket(packet);

        broadcastToTopic(topic, packet, server);
        recordBacklog(topic, packet);
      }
    } catch (e) {
      // Non-JSON or malformed message ignored
    }
  });

  const cleanup = () => {
    for (const t of userTopics) {
      removeSubscriber(t, server);
    }
    sockets.delete(server);
  };

  server.addEventListener('close', cleanup);
  server.addEventListener('error', cleanup);
}

function addSubscriber(topic, ws) {
  if (!topicSubscribers.has(topic)) {
    topicSubscribers.set(topic, new Set());
  }
  topicSubscribers.get(topic).add(ws);
}

function removeSubscriber(topic, ws) {
  if (topicSubscribers.has(topic)) {
    const set = topicSubscribers.get(topic);
    set.delete(ws);
    if (set.size === 0) topicSubscribers.delete(topic);
  }
}

function getSubscriberCount(topic) {
  return (topicSubscribers.get(topic) || new Set()).size;
}

function broadcastToTopic(topic, packet, senderWs) {
  const subscribers = topicSubscribers.get(topic);
  if (!subscribers) return;

  const dataStr = JSON.stringify({
    event: 'message',
    topic: topic,
    message: packet,
    timestamp: Date.now()
  });

  for (const ws of subscribers) {
    if (ws !== senderWs) {
      try {
        ws.send(dataStr);
      } catch (e) {
        // Dead socket, will be cleaned up on close
      }
    }
  }
}

function recordBacklog(topic, packet) {
  messageBacklog.push({ topic, packet, timestamp: Date.now() });
  if (messageBacklog.length > 50) {
    messageBacklog.shift();
  }
}
