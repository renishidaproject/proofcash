# ProofCash 3-VPS Seed & RPC Deployment Kit

Generic operator guide for deploying **3 independent `proofcashd` nodes** (e.g., 2 P2P seed-only nodes + 1 public HTTPS JSON-RPC node) on Ubuntu 22.04/24.04 VPS hosts (any provider: Hetzner, Linode, DigitalOcean, Oracle Ampere, or bare metal).

> **Security Note:** Never commit real server IPs, SSH keys, TLS certificates, or `.env` secrets to Git. Replace all `<PLACEHOLDER>` values directly on each VPS.

---

## 1. Recommended 3-Node Topology

| Role | Host | Public Ports | Internal Ports |
| --- | --- | --- | --- |
| Seed Node 1 | `<SEED1_IP>` | `22/tcp`, `8333/tcp`, `8333/udp` | RPC disabled |
| Seed Node 2 | `<SEED2_IP>` | `22/tcp`, `8333/tcp`, `8333/udp` | RPC disabled |
| RPC + Seed Node 3 | `<RPC_IP>` | `22/tcp`, `80/tcp`, `443/tcp`, `8333/tcp`, `8333/udp` | `127.0.0.1:8332` (proxied by Caddy) |

Minimum specs per VPS: 1–2 vCPU, 2 GB RAM, 20 GB SSD.

---

## 2. Firewall Setup (UFW)

On **Seed 1 & Seed 2**:
```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp
sudo ufw allow 8333/tcp
sudo ufw allow 8333/udp
sudo ufw enable
```

On **RPC Node 3**:
```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 8333/tcp
sudo ufw allow 8333/udp
sudo ufw enable
```

Never expose `8332/tcp` directly to the public internet; always bind `--rpc-bind 127.0.0.1` behind a TLS reverse proxy.

---

## 3. Install Binary & System User

Verify the release binary checksum against `SHA256SUMS-binaries.txt` before installing:

```bash
sudo useradd --system --home /var/lib/proofcash --create-home --shell /usr/sbin/nologin proofcash
sudo install -m 0755 proofcashd-linux-x86_64 /usr/local/bin/proofcashd
sudo mkdir -p /var/lib/proofcash/data
sudo chown -R proofcash:proofcash /var/lib/proofcash
```

---

## 4. `systemd` Unit File

Save to `/etc/systemd/system/proofcashd.service`.

**For Seed Nodes (`<SEED1_IP>`, `<SEED2_IP>`):**
```ini
[Unit]
Description=ProofCash P2P Seed Node
After=network-online.target
Wants=network-online.target

[Service]
User=proofcash
Group=proofcash
ExecStart=/usr/local/bin/proofcashd \
  --network testnet \
  --datadir /var/lib/proofcash/data \
  --p2p-port 8333 \
  --seed-mode \
  --peer <OTHER_SEED_IP>:8333 \
  --peer <RPC_IP>:8333
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/proofcash/data
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

**For RPC Node 3:** replace `--seed-mode` with `--rpc-bind 127.0.0.1 --rpc-port 8332 --enable-rpc`.

Switch `--network testnet` to `--network mainnet` only when activating the audited Mainnet launch release (locked pre-launch until **July 1, 2027 00:00:00 JST**).

Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now proofcashd
sudo systemctl status proofcashd
journalctl -u proofcashd -f
```

---

## 5. Caddy TLS Reverse Proxy (RPC Node 3 Only)

`/etc/caddy/Caddyfile`:
```caddy
rpc.example.org {
    request_body {
        max_size 64KB
    }
    reverse_proxy 127.0.0.1:8332
}
```

Reload Caddy:
```bash
sudo systemctl reload caddy
curl https://rpc.example.org/health
```

---

## 6. Backups & Health Checks

Back up `state.bin` atomically while `proofcashd` is running (writes use temp file + `fsync` + rename):
```bash
cp /var/lib/proofcash/data/state.bin /var/lib/proofcash/state.bin.$(date -u +%Y%m%dT%H%M%SZ)
```

Verify peer connectivity and tip height:
```bash
curl -s http://127.0.0.1:8332/health | jq .
```
