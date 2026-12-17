#!/usr/bin/env bash
# ==============================================================================
# ProofCash Sovereign Reference Node & Seed Daemon (proofcashd) Turnkey Installer
# Configures a 24/7 background node daemon, P2P gossip mesh, and SSL JSON-RPC gateway.
#
# Supported OS: Ubuntu 22.04 / 24.04 LTS, Debian 12
# Author: Ren Ishida (October 2026)
# ==============================================================================

set -euo pipefail

DOMAIN="${1:-rpc.proofcash.org}"
EMAIL="${2:-renishida@proton.me}"
NETWORK="${3:-mainnet}"
NODE_ROLE="${4:-full}" # Roles: 'rpc', 'seed', or 'full' (both)

echo "=================================================================="
echo "  PROOFCASHD TURNKEY NODE & SEED INSTALLER                       "
echo "  Target Domain:  ${DOMAIN}                                       "
echo "  Network Mode:   ${NETWORK}                                      "
echo "  Node Role:      ${NODE_ROLE}                                    "
echo "  Admin Contact:  ${EMAIL}                                        "
echo "=================================================================="

# 1. Install prerequisites
echo "-> [1/7] Installing build essentials, git, nginx, ufw, and certbot..."
sudo apt-get update -qq
sudo apt-get install -y -qq build-essential git curl nginx certbot python3-certbot-nginx ufw

# 2. Configure UFW Firewall rules
echo "-> [2/7] Configuring network firewall (UFW)..."
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp comment 'SSH Remote Access'
sudo ufw allow 80/tcp comment 'HTTP ACME Certbot'
sudo ufw allow 443/tcp comment 'HTTPS Secure RPC Gateway'
sudo ufw allow 8333/tcp comment 'ProofCash P2P Gossip Mesh'
sudo ufw allow 8333/udp comment 'ProofCash P2P Discovery'
sudo ufw deny 8332/tcp comment 'Block Direct External Access to Raw Node RPC'
sudo ufw deny 8080/tcp comment 'Block Direct External Access to Rosetta Port'
echo "y" | sudo ufw enable || true

# 3. Install Rust compiler toolchain if not present
if ! command -v cargo &> /dev/null; then
    echo "-> [3/7] Installing Rust compiler toolchain..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    source "$HOME/.cargo/env"
else
    echo "-> [3/7] Rust compiler already installed ($(cargo --version))."
fi

# 4. Clone or build latest ProofCash source
echo "-> [4/7] Fetching and compiling ProofCash source with release optimizations..."
BUILD_DIR="/tmp/proofcash-build"
rm -rf "$BUILD_DIR"
git clone --depth 1 https://github.com/renishidaproject/proofcash.git "$BUILD_DIR"

cd "$BUILD_DIR/proofcash/crates/proofcash-node"
cargo build --release
sudo cp target/release/proofcashd /usr/local/bin/proofcashd
sudo chmod +x /usr/local/bin/proofcashd

# 5. Create dedicated service user and data directory
echo "-> [5/7] Provisioning proofcash service user and state directory..."
sudo id -u proofcash &>/dev/null || sudo useradd -r -s /bin/false proofcash
DATA_DIR="/var/lib/proofcash/data"
sudo mkdir -p "$DATA_DIR"
sudo chown -R proofcash:proofcash "$DATA_DIR"

# Determine daemon flags based on role
DAEMON_FLAGS="--daemon --network ${NETWORK} --datadir ${DATA_DIR}"
if [[ "$NODE_ROLE" == "seed" || "$NODE_ROLE" == "full" ]]; then
    DAEMON_FLAGS="${DAEMON_FLAGS} --p2p-port 8333 --seed-mode"
fi
if [[ "$NODE_ROLE" == "rpc" || "$NODE_ROLE" == "full" ]]; then
    DAEMON_FLAGS="${DAEMON_FLAGS} --rpc-port 8332 --rpc-bind 127.0.0.1"
fi

# Create Systemd Service for 24/7 continuous operation
sudo tee /etc/systemd/system/proofcashd.service > /dev/null << EOF
[Unit]
Description=ProofCash Sovereign Reference Node Daemon (${NODE_ROLE})
After=network.target

[Service]
Type=simple
User=proofcash
Group=proofcash
ExecStart=/usr/local/bin/proofcashd ${DAEMON_FLAGS}
Restart=always
RestartSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now proofcashd

# 6. Configure Nginx reverse proxy (for RPC/Full nodes)
if [[ "$NODE_ROLE" == "rpc" || "$NODE_ROLE" == "full" ]]; then
    echo "-> [6/7] Configuring Nginx reverse proxy with 64 KB anti-DoS cap for ${DOMAIN}..."
    NGINX_CONF="/etc/nginx/sites-available/${DOMAIN}"

    sudo tee "$NGINX_CONF" > /dev/null << EOF
limit_req_zone \$binary_remote_addr zone=proofcash_rpc_limit:10m rate=30r/s;

server {
    listen 80;
    server_name ${DOMAIN};

    client_max_body_size 64k;

    location / {
        limit_req zone=proofcash_rpc_limit burst=50 nodelay;
        proxy_pass http://127.0.0.1:8332;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
}
EOF

    sudo ln -sf "$NGINX_CONF" /etc/nginx/sites-enabled/
    sudo rm -f /etc/nginx/sites-enabled/default
    sudo nginx -t && sudo systemctl reload nginx

    # 7. Request Automated Let's Encrypt SSL
    echo "-> [7/7] Requesting automated SSL certificate from Let's Encrypt..."
    if sudo certbot --nginx -d "${DOMAIN}" --non-interactive --agree-tos -m "${EMAIL}" --redirect; then
        echo "✓ SSL Certificate successfully acquired and HTTPS activated!"
    else
        echo "⚠️ Notice: Certbot was unable to acquire an SSL certificate automatically."
        echo "   Ensure your DNS A-Record for '${DOMAIN}' points to this server's public IP,"
        echo "   then run: sudo certbot --nginx -d ${DOMAIN}"
    fi
else
    echo "-> [6/7] Seed mode selected; skipping Nginx RPC configuration."
    echo "-> [7/7] Direct P2P Gossip Mesh active on Port 8333."
fi

echo ""
echo "=================================================================="
echo "✓ PROOFCASHD NODE DEPLOYMENT COMPLETE!                            "
echo "  Node Role:     ${NODE_ROLE}                                     "
echo "  P2P Mesh Port: 8333 (TCP/UDP open)                              "
if [[ "$NODE_ROLE" == "rpc" || "$NODE_ROLE" == "full" ]]; then
echo "  HTTPS RPC URL: https://${DOMAIN}/                               "
fi
echo "  Service Cmd:   sudo systemctl status proofcashd                 "
echo "  Realtime Logs: sudo journalctl -u proofcashd -f                 "
echo "=================================================================="
