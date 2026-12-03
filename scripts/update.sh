#!/usr/bin/env bash
# Back-up maken en de stack opnieuw bouwen/starten (na het vervangen van de code).
set -euo pipefail
cd "$(dirname "$0")/.."
TS=$(date +%Y%m%d-%H%M%S)
mkdir -p backups
mkdir -p authelia logs crowdsec/config crowdsec/data
for k in CF_API_TOKEN CF_TUNNEL_TOKEN COMPOSE_PROFILES CF_READ_ONLY GITHUB_TOKEN; do
  grep -q "^$k=" .env || echo "$k=" >> .env
done
for k in CROWDSEC_BOUNCER_KEY CROWDSEC_REG_TOKEN; do
  grep -qE "^$k=.+" .env || { sed -i "/^$k=/d" .env; echo "$k=$(openssl rand -hex 24)" >> .env; }
done
if [ -z "${SKIP_BACKUP:-}" ]; then
  tar czf "backups/backup-$TS.tgz" --exclude=data/backups data authelia crowdsec/config traefik/letsencrypt .env secrets
  echo ">> Back-up: backups/backup-$TS.tgz"
fi
bash scripts/install-updater.sh || true
PULL="traefik authelia crowdsec"
# cloudflared alleen meenemen als je de tunnel gebruikt (COMPOSE_PROFILES=cloudflare in .env)
grep -qE '^COMPOSE_PROFILES=.*cloudflare' .env && PULL="$PULL cloudflared"
docker compose pull $PULL
# --pull: ook het basisimage (python) opnieuw ophalen, zodat beveiligingsfixes daarin meekomen
docker compose build --pull dashboard gate
docker compose up -d --build
docker image prune -f >/dev/null
echo ">> Bijgewerkt."
