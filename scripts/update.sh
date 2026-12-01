#!/usr/bin/env bash
# Back-up maken en de stack opnieuw bouwen/starten (na het vervangen van de code).
set -euo pipefail
cd "$(dirname "$0")/.."
TS=$(date +%Y%m%d-%H%M%S)
mkdir -p backups
mkdir -p authelia logs crowdsec/config crowdsec/data
for k in CROWDSEC_BOUNCER_KEY CROWDSEC_REG_TOKEN; do
  grep -qE "^$k=.+" .env || { sed -i "/^$k=/d" .env; echo "$k=$(openssl rand -hex 24)" >> .env; }
done
tar czf "backups/backup-$TS.tgz" data authelia crowdsec/config traefik/letsencrypt .env
echo ">> Back-up: backups/backup-$TS.tgz"
docker compose pull traefik authelia crowdsec
docker compose up -d --build
docker image prune -f >/dev/null
echo ">> Bijgewerkt."
