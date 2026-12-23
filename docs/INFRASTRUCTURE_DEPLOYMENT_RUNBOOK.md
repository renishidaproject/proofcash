# ProofCash Infrastructure Deployment Runbook
## Master Operational Manual: Cloudflare Edge Relay, Namecheap DNS & Multi-Region VPS Seed Nodes

> **Target Network:** ProofCash (`PCASH`) Layer-1 Mainnet / Chaosnet  
> **Author:** Ren Ishida (`renishida@proton.me`), Core Protocol Engineering  
> **Classification:** Technical Deployment Runbook  
> **Version:** 1.0 (Production Master)  

---

## Architecture Overview

ProofCash’s decentralized settlement substrate relies on three distinct physical and edge infrastructure layers:

```mermaid
flowchart TD
    subgraph MobileClients["Edge Clients & Wallets"]
        W1["Mobile PWA Wallet (iOS / Android)"]
        W2["Browser Extension / Web Client"]
        W3["Edge Mining Devices (Termux / Laptop)"]
    end

    subgraph EdgeRelay["1. Cloudflare Edge Mesh (relay.proofcash.org)"]
        CR["Zero-Knowledge WebSocket & HTTP Pub/Sub Router<br/>(300+ Cities / Free Tier / 100k req/day)"]
    end

    subgraph SeedMesh["2. Global P2P Bootstrap Seed Mesh (Port 8333)"]
        S1["seed1.proofcash.org<br/>(US-East / Hetzner or Linode VPS)"]
        S2["seed2.proofcash.org<br/>(EU-Frankfurt / OVH or Hetzner VPS)"]
        S3["seed-asia.proofcash.org<br/>(Asia-Tokyo / Vultr or Linode VPS)"]
    end

    subgraph PublicRPC["3. Public Secure RPC Gateways (Port 443)"]
        R1["rpc.proofcash.org (Primary Gateway)"]
        R2["rpc-backup.proofcash.org (Secondary Failover)"]
    end

    MobileClients <-->|Encrypted eUTXOs / WebSockets| EdgeRelay
    EdgeRelay <-->|Transaction Ingestion| PublicRPC
    PublicRPC <-->|P2P Sync| SeedMesh
    SeedMesh <-->|P2P Block & STARK Gossip| SeedMesh
```

---

## 1. Cloudflare Edge Mesh Relay Deployment (`relay.proofcash.org`)

The Cloudflare Edge Relay is a zero-knowledge WebSocket and HTTP pub/sub router deployed across 300+ global edge locations. It allows mobile wallets and edge miners to gossip encrypted eUTXO packets in real-time without needing port-forwarding or public IP addresses.

### Cost & Resource Profile:
* **Cloudflare Workers Plan:** 100% Free Tier ($0/month).
* **Capacity:** 100,000 requests/day, unlimited WebSockets included.
* **Privacy:** Zero-Knowledge. Only blind 32-byte topic hashes and encrypted eUTXO payloads pass through edge memory; zero private keys or plaintext balances are handled.

### Deployment Method A: Instant Cloudflare Web Dashboard (No CLI)
1. Log in to your **[Cloudflare Dashboard](https://dash.cloudflare.com/)**.
2. Navigate to **Workers & Pages** in the left sidebar $\rightarrow$ click **Overview**.
3. Click the blue **Create Application** button $\rightarrow$ select **Create Worker**.
4. Set the worker name to `proofcash-relay` $\rightarrow$ click **Deploy**.
5. On the success screen, click **Edit Code** (Quick Editor).
6. Open your local file [`cloudflare-relay/worker.js`](file:///c:/xampp/htdocs/2026/cloudflare-relay/worker.js), copy the entire code, and paste it into the Cloudflare online code editor (overwriting all default template code).
7. Click the blue **Deploy** button in the top right.
8. **Add Custom Domain (`relay.proofcash.org`):**
   * In the worker settings, click the **Settings** tab $\rightarrow$ click **Triggers**.
   * Under **Custom Domains**, click **Add Custom Domain**.
   * Enter: `relay.proofcash.org` $\rightarrow$ click **Add Custom Domain**.
   * Cloudflare will automatically provision an edge SSL certificate and bind DNS within 60 seconds.

### Deployment Method B: Automated CLI via Wrangler
If you prefer deploying from your terminal:
```bash
cd c:\xampp\htdocs\2026\cloudflare-relay
npx wrangler login
npx wrangler deploy
```

### Verification Test:
Run the following curl command in PowerShell or terminal:
```bash
curl https://relay.proofcash.org/health
```
Expected JSON Response:
```json
{
  "status": "online",
  "service": "ProofCash Edge Mesh Relay",
  "version": "1.0.0",
  "activeSockets": 0,
  "activeTopics": 0,
  "maxPayloadBytes": 65536,
  "timestamp": 1798729200000
}
```

---

## 2. Namecheap DNS Host Records & DNSSEC Configuration

To establish clean, secure routing for your primary domain (`proofcash.org`) and secondary backup domain (`proofcash.online`), configure the following DNS records in your Namecheap Dashboard:

### 2.1 Namecheap Host Records Table

Navigate to **Namecheap Dashboard** $\rightarrow$ **Domain List** $\rightarrow$ Click **MANAGE** on `proofcash.org` $\rightarrow$ Click **Advanced DNS** $\rightarrow$ Add the following records:

| Type | Host | Value / Target | TTL | Description |
| :--- | :--- | :--- | :--- | :--- |
| **A Record** | `@` | `185.199.108.153` | Automatic | GitHub Pages Root IP 1 |
| **A Record** | `@` | `185.199.109.153` | Automatic | GitHub Pages Root IP 2 |
| **A Record** | `@` | `185.199.110.153` | Automatic | GitHub Pages Root IP 3 |
| **A Record** | `@` | `185.199.111.153` | Automatic | GitHub Pages Root IP 4 |
| **CNAME** | `www` | `renishidaproject.github.io.` | Automatic | Main Web Portal Alias |
| **CNAME** | `explorer` | `renishidaproject.github.io.` | Automatic | Public Block Explorer |
| **CNAME** | `relay` | `proofcash-relay.<your-account>.workers.dev.` | Automatic | Cloudflare Edge Relay |
| **A Record** | `rpc` | `<VPS_1_PUBLIC_IP>` | 5 min | Primary JSON-RPC Node (Port 443) |
| **A Record** | `rpc-backup` | `<VPS_2_PUBLIC_IP>` | 5 min | Secondary JSON-RPC Node (Port 443) |
| **A Record** | `seed1` | `<VPS_1_PUBLIC_IP>` | 5 min | US-East P2P Seed (Port 8333) |
| **A Record** | `seed2` | `<VPS_2_PUBLIC_IP>` | 5 min | EU-Frankfurt P2P Seed (Port 8333) |
| **A Record** | `seed-asia` | `<VPS_3_PUBLIC_IP>` | 5 min | Asia-Tokyo P2P Seed (Port 8333) |

### 2.2 Enabling DNSSEC on Namecheap
1. On the primary **Domain** tab in Namecheap, scroll down to **Advanced Features**.
2. Locate the **DNSSEC** toggle $\rightarrow$ switch it to **ON**.
3. If using Cloudflare DNS, copy the Cloudflare DS record parameters (Key Tag, Algorithm, Digest Type, Digest) and paste them into Namecheap. This prevents DNS cache-poisoning and BGP hijacking attacks against your nodes.

---

## 3. Multi-Region VPS Seed Node Deployment (US, EU, Asia)

To ensure high availability and prevent split-brain network partitions, deploy **3 bootstrap seed nodes** across independent geographical zones:

### Recommended Hosting Providers (Low Cost / High Bandwidth):
* **Node 1 (US-East - New York / Ashburn):** Hetzner Cloud (CPX11, ~\$4.50/mo) or Linode (\$5/mo).
* **Node 2 (Europe - Frankfurt / Nuremberg):** Hetzner Cloud (CPX11, ~\$4.50/mo) or OVH (\$4.20/mo).
* **Node 3 (Asia - Tokyo / Singapore):** Vultr (\$5/mo) or Linode (\$5/mo).

### Provisioning Steps for Each VPS (Ubuntu 22.04 / 24.04 LTS):

1. **Connect via SSH:**
   ```bash
   ssh root@<VPS_IP>
   ```

2. **Download the Hardened Turnkey Setup Script:**
   ```bash
   curl -sSL https://raw.githubusercontent.com/renishidaproject/proofcash/main/scripts/setup_node.sh -o setup_node.sh
   chmod +x setup_node.sh
   ```

3. **Execute Deployment Based on Node Role:**

   * **For VPS 1 (Primary RPC + US Seed Node):**
     ```bash
     sudo ./setup_node.sh rpc.proofcash.org renishida@proton.me mainnet full
     ```
   * **For VPS 2 (Backup RPC + EU Seed Node):**
     ```bash
     sudo ./setup_node.sh rpc-backup.proofcash.org renishida@proton.me mainnet full
     ```
   * **For VPS 3 (Pure Asia P2P Seed Node):**
     ```bash
     sudo ./setup_node.sh seed-asia.proofcash.org renishida@proton.me mainnet seed
     ```

4. **What the Script Configures Automatically:**
   * Installs build essentials, Rust compiler toolchain, git, nginx, and certbot.
   * Configures UFW firewall to open Port `22` (SSH), Port `80` (HTTP), Port `443` (HTTPS), and Port `8333` TCP/UDP (P2P Gossip Mesh).
   * Compiles `proofcashd` with release optimizations (`--release`).
   * Provisions an isolated non-root system service user (`proofcash`).
   * Installs and starts a 24/7 background `systemd` daemon (`proofcashd.service`).
   * Generates a free Let's Encrypt SSL/TLS certificate for your subdomain and configures Nginx with a 64 KB anti-DoS body filter.

---

## 4. Live P2P Health Check & Telemetry Verification

Once deployed, verify that the infrastructure is healthy and communicating:

### 1. Check P2P Port 8333 Connectivity (Remote Network Check)
From your local workstation, test that Port 8333 is open and responding on each seed node:
```powershell
Test-NetConnection -ComputerName seed1.proofcash.org -Port 8333
Test-NetConnection -ComputerName seed2.proofcash.org -Port 8333
Test-NetConnection -ComputerName seed-asia.proofcash.org -Port 8333
```
Expected output: `TcpTestSucceeded : True`.

### 2. Check JSON-RPC HTTPS API Endpoint
Test that the secure JSON-RPC interface is responding with valid blockchain information:
```powershell
curl -X POST https://rpc.proofcash.org/ `
  -H "Content-Type: application/json" `
  -d '{"jsonrpc":"2.0","id":1,"method":"getblockchaininfo","params":[]}'
```
Expected response:
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "network": "mainnet",
    "height": 0,
    "bestblockhash": "0x407166d8a593ee87faaad0394c1f714440c81f94707634334e1f8498c753ceef",
    "genesis_activation_timestamp": 1798729200000,
    "peers_connected": 2
  }
}
```

### 3. Check Systemd Realtime Node Logs
On the VPS instance, monitor the live consensus telemetry:
```bash
sudo journalctl -u proofcashd -f
```

---

## 5. Automated Node Monitoring & Watchdog Script

To ensure 99.99% uptime across all seed nodes, install a lightweight watchdog cron job on each VPS that automatically restarts `proofcashd` if the daemon ever becomes unresponsive:

```bash
sudo tee /usr/local/bin/proofcash-watchdog.sh > /dev/null << 'EOF'
#!/usr/bin/env bash
# Ping local node RPC on port 8332
RESPONSE=$(curl -s -m 5 -X POST http://127.0.0.1:8332/ -H "Content-Type: application/json" -d '{"jsonrpc":"2.0","id":99,"method":"ping","params":[]}')

if [[ "$RESPONSE" != *"result"* ]]; then
    echo "[$(date)] proofcashd unresponsive. Restarting systemd service..." >> /var/log/proofcash-watchdog.log
    systemctl restart proofcashd
fi
EOF

sudo chmod +x /usr/local/bin/proofcash-watchdog.sh
# Run every 5 minutes via cron
(crontab -l 2>/dev/null; echo "*/5 * * * * /usr/local/bin/proofcash-watchdog.sh") | crontab -
```

---
*ProofCash Infrastructure Runbook — Canonical Architecture (October 2026)*
