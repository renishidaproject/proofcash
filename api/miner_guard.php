<?php
/**
 * ProofCash Protocol — IP Mining Anti-Farming & Sybil Defense Guard (Hardened)
 * 
 * Enforces strictly ONE active edge mining device per public IP address.
 * Hardened against:
 * - HTTP Header Spoofing (X-Forwarded-For / CF-Connecting-IP forgery)
 * - Unauthorized Slot Eviction (Requires leaseToken authentication)
 * - Sybil Farm Subsidies Monopolization
 * 
 * Author: Ren Ishida (October 2026 - Hardened November 2026)
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, X-Lease-Token');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit;
}

$slotsFile = __DIR__ . '/miner_slots.json';
$LEASE_DURATION_SECONDS = 15 * 60; // 15-minute lease per IP

// -------------------------------------------------------------
// 1. Anti-Spoofing Client IP Resolution
// -------------------------------------------------------------
// Known Cloudflare IPv4 CIDRs (RFC compliant validation)
$cloudflareV4Ranges = [
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
    '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
    '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22'
];

function ipInCidr($ip, $cidr) {
    list($subnet, $bits) = explode('/', $cidr);
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || !filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return false;
    }
    $ipLong = ip2long($ip);
    $subnetLong = ip2long($subnet);
    $mask = -1 << (32 - (int)$bits);
    return ($ipLong & $mask) === ($subnetLong & $mask);
}

function isFromTrustedProxy($remoteAddr, $ranges) {
    if ($remoteAddr === '127.0.0.1' || $remoteAddr === '::1') {
        return true;
    }
    foreach ($ranges as $range) {
        if (ipInCidr($remoteAddr, $range)) {
            return true;
        }
    }
    return false;
}

$remoteAddr = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
$isTrusted = isFromTrustedProxy($remoteAddr, $cloudflareV4Ranges);

// Only accept proxy headers IF request truly arrived via trusted Cloudflare proxy or loopback
$clientIp = $remoteAddr;
if ($isTrusted) {
    if (!empty($_SERVER['HTTP_CF_CONNECTING_IP']) && filter_var($_SERVER['HTTP_CF_CONNECTING_IP'], FILTER_VALIDATE_IP)) {
        $clientIp = $_SERVER['HTTP_CF_CONNECTING_IP'];
    } elseif (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $parts = explode(',', $_SERVER['HTTP_X_FORWARDED_FOR']);
        $candidate = trim($parts[0]);
        if (filter_var($candidate, FILTER_VALIDATE_IP)) {
            $clientIp = $candidate;
        }
    }
}

// Clean cryptographic IP hash for zero-knowledge privacy
$ipKey = hash('sha256', $clientIp . '_proofcash_ip_salt_v2');

// Read existing slots
$slots = [];
if (file_exists($slotsFile)) {
    $content = @file_get_contents($slotsFile);
    if ($content) {
        $slots = json_decode($content, true) ?: [];
    }
}

$now = time();
// Prune expired slots
foreach ($slots as $k => $slot) {
    if (($now - ($slot['lastHeartbeat'] ?? 0)) > $LEASE_DURATION_SECONDS) {
        unset($slots[$k]);
    }
}

$rawInput = file_get_contents('php://input');
if (empty($rawInput) && php_sapi_name() === 'cli') {
    $rawInput = @file_get_contents('php://stdin');
}
$input = json_decode($rawInput, true) ?: [];
$action = $input['action'] ?? ($_GET['action'] ?? 'claim');
$minerAddr = trim($input['miner'] ?? ($_GET['miner'] ?? ''));
$providedToken = trim($input['leaseToken'] ?? ($_SERVER['HTTP_X_LEASE_TOKEN'] ?? ($_GET['leaseToken'] ?? '')));

// Validate miner address format (supports Mainnet pc1q, Testnet tpc1q, and pcash1)
if (!empty($minerAddr) && !preg_match('/^(t?pc1|pcash1)[a-zA-Z0-9_]{10,80}$/', $minerAddr)) {
    http_response_code(400);
    echo json_encode(['allowed' => false, 'error' => 'ERR_INVALID_MINER_ADDRESS: Malformed address format']);
    exit;
}

// -------------------------------------------------------------
// 2. Action: RELEASE (With Token Authentication)
// -------------------------------------------------------------
if ($action === 'release') {
    if (isset($slots[$ipKey])) {
        $slot = $slots[$ipKey];
        // Enforce lease token authentication to prevent competitor eviction spoofing
        if (!empty($slot['leaseToken']) && !hash_equals($slot['leaseToken'], $providedToken)) {
            http_response_code(403);
            echo json_encode([
                'status' => 'error',
                'code' => 'ERR_UNAUTHORIZED_RELEASE',
                'error' => 'Invalid or missing leaseToken. Cannot release another miner\'s active slot.'
            ]);
            exit;
        }

        if ($slot['miner'] === $minerAddr) {
            unset($slots[$ipKey]);
            @file_put_contents($slotsFile, json_encode($slots), LOCK_EX);
        }
    }
    echo json_encode(['status' => 'released', 'ip' => $clientIp]);
    exit;
}

// -------------------------------------------------------------
// 3. Action: CLAIM or RENEW
// -------------------------------------------------------------
if (isset($slots[$ipKey])) {
    $existing = $slots[$ipKey];
    $isSameMiner = ($existing['miner'] === $minerAddr);
    $timeSinceHeartbeat = $now - ($existing['lastHeartbeat'] ?? 0);

    if (!$isSameMiner && ($timeSinceHeartbeat < $LEASE_DURATION_SECONDS)) {
        $remaining = $LEASE_DURATION_SECONDS - $timeSinceHeartbeat;
        http_response_code(429);
        echo json_encode([
            'allowed' => false,
            'code' => 'ERR_IP_MINER_LIMIT',
            'error' => 'Only 1 active edge miner device is allowed per IP network.',
            'activeMiner' => substr($existing['miner'], 0, 14) . '...',
            'cooldownSeconds' => $remaining,
            'ip' => $clientIp
        ]);
        exit;
    }

    // If renewing, verify leaseToken if present
    if ($isSameMiner && !empty($existing['leaseToken']) && !empty($providedToken)) {
        if (!hash_equals($existing['leaseToken'], $providedToken)) {
            http_response_code(403);
            echo json_encode([
                'allowed' => false,
                'code' => 'ERR_INVALID_LEASE_TOKEN',
                'error' => 'Renewal failed: leaseToken mismatch.'
            ]);
            exit;
        }
    }
}

// Generate new cryptographically secure lease token
$leaseToken = bin2hex(random_bytes(24));

$slots[$ipKey] = [
    'miner' => $minerAddr,
    'leaseToken' => $leaseToken,
    'lastHeartbeat' => $now,
    'startedAt' => $slots[$ipKey]['startedAt'] ?? $now
];

@file_put_contents($slotsFile, json_encode($slots), LOCK_EX);

echo json_encode([
    'allowed' => true,
    'status' => 'granted',
    'ip' => $clientIp,
    'leaseToken' => $leaseToken,
    'leaseSeconds' => $LEASE_DURATION_SECONDS
]);
