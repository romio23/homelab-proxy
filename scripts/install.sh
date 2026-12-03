#!/usr/bin/env bash
# Draai dit IN de LXC (als root), vanuit of met pad naar de homelab-proxy-map.
set -euo pipefail
cd "$(dirname "$0")/.."
DIR=$(pwd)

if ! command -v docker >/dev/null; then
  echo ">> Docker installeren…"
  apt-get update -qq && apt-get install -y -qq curl ca-certificates >/dev/null
  curl -fsSL https://get.docker.com | sh
fi

mkdir -p data authelia logs crowdsec/config crowdsec/data traefik/dynamic traefik/letsencrypt secrets
chmod 700 secrets data

if [ ! -f .env ]; then
  cp .env.example .env
  PW=$(head -c 18 /dev/urandom | base64 | tr -d '/+=' | head -c 20)
  sed -i "s|^ADMIN_PASSWORD=.*|ADMIN_PASSWORD=$PW|" .env
  sed -i "s|^CROWDSEC_BOUNCER_KEY=.*|CROWDSEC_BOUNCER_KEY=$(openssl rand -hex 24)|; s|^CROWDSEC_REG_TOKEN=.*|CROWDSEC_REG_TOKEN=$(openssl rand -hex 24)|" .env
  chmod 600 .env
  echo ">> .env aangemaakt met een willekeurig admin-wachtwoord: $PW"
  echo "   Vul nu ACME_EMAIL en TRANSIP_LOGIN in:  nano $DIR/.env"
fi

if [ ! -f secrets/transip.key ]; then
  echo
  echo "!! secrets/transip.key ontbreekt."
  echo "   Plak je TransIP private key in:  nano $DIR/secrets/transip.key"
  echo "   en draai dit script daarna opnieuw."
  exit 1
fi
chmod 600 secrets/transip.key

if grep -q "^ACME_EMAIL=jij@example.nl" .env || grep -q "^TRANSIP_LOGIN=jouwlogin" .env; then
  echo "!! Vul eerst ACME_EMAIL en TRANSIP_LOGIN in .env in."; exit 1
fi

echo ">> Stack starten…"
docker compose up -d --build
bash scripts/install-updater.sh || true

IP=$(hostname -I | awk '{print $1}')
echo
echo "Klaar!"
echo "  Dashboard:         http://$IP:8080"
echo "  Traefik-dashboard: alleen op de LXC zelf (ssh -L 8081:127.0.0.1:8081 root@$IP)"
echo "  Logs:              docker compose -f $DIR/docker-compose.yml logs -f"
