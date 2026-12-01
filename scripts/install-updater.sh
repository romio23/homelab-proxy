#!/usr/bin/env bash
# Draai IN de LXC als root. Installeert de systemd-eenheid waarmee het dashboard-knoppen
# 'Nu bijwerken' en 'Herstellen' werken. Veilig om vaker te draaien.
set -euo pipefail
APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"
[ "$(id -u)" -eq 0 ] || exit 0
command -v systemctl >/dev/null 2>&1 || { echo "systemd niet gevonden; update-knop niet geïnstalleerd"; exit 0; }
chmod +x "$APP_DIR/scripts/self-update.sh"
cat > /etc/systemd/system/homelab-proxy-update.service <<UNIT
[Unit]
Description=Homelab Proxy: update of herstel uitvoeren (aangevraagd door het dashboard)
After=docker.service

[Service]
Type=oneshot
Environment=HOME=/root
ExecStart=/bin/bash $APP_DIR/scripts/self-update.sh
TimeoutStartSec=3600
UNIT
cat > /etc/systemd/system/homelab-proxy-update.path <<UNIT
[Unit]
Description=Homelab Proxy: wacht op een update-aanvraag van het dashboard

[Path]
PathExists=$APP_DIR/data/update-request
Unit=homelab-proxy-update.service

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now homelab-proxy-update.path >/dev/null 2>&1
mkdir -p "$APP_DIR/data"
touch "$APP_DIR/data/updater-installed"
echo ">> Update-knop geïnstalleerd."
