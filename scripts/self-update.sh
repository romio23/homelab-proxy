#!/usr/bin/env bash
# Draait IN de LXC als root. Voert een update of herstelactie uit die het dashboard heeft aangevraagd
# (data/update-request, opgepikt door homelab-proxy-update.path), of handmatig:
#   bash scripts/self-update.sh update
#   bash scripts/self-update.sh restore backup-YYYYMMDD-HHMMSS.tgz     (bestand in data/backups/)
set -uo pipefail

# Dit script wordt tijdens de update zelf vervangen: eerst een kopie elders draaien.
if [ -z "${HP_REEXEC:-}" ]; then
  APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"
  cp "$0" /tmp/hp-self-update.sh
  HP_REEXEC=1 HP_APP_DIR="$APP_DIR" exec bash /tmp/hp-self-update.sh "$@"
fi
APP_DIR="$HP_APP_DIR"
cd "$APP_DIR" || exit 1
REQ=data/update-request
STATUS=data/update-status.json
GITHUB_REPO="romio23/homelab-proxy"; GITHUB_BRANCH="main"
GITHUB_TOKEN=""
[ -f .env ] && { v=$(grep -E '^GITHUB_TOKEN=.+' .env | tail -1 | cut -d= -f2-); GITHUB_TOKEN="$v"; }
[ -f .env ] && { v=$(grep -E '^GITHUB_REPO=.+' .env | tail -1 | cut -d= -f2-); [ -n "$v" ] && GITHUB_REPO="$v"
                 v=$(grep -E '^GITHUB_BRANCH=.+' .env | tail -1 | cut -d= -f2-); [ -n "$v" ] && GITHUB_BRANCH="$v"; }

if [ $# -ge 1 ]; then ACTION="$1"; ARG="${2:-}"
elif [ -f "$REQ" ]; then read -r ACTION ARG < "$REQ"; rm -f "$REQ"
else exit 0; fi
ARG="${ARG:-}"

STARTED=$(date +%s); FROM=""; TO=""
ver() { grep -ho '[0-9][0-9.]*' "$1" 2>/dev/null | head -1; }
clean() { printf '%s' "$1" | tr -d '"\\' | tr '\n' ' ' | cut -c1-300; }
status() { # state step [message]
  printf '{"state":"%s","action":"%s","step":"%s","from":"%s","to":"%s","started":%s,"updated":%s,"message":"%s"}\n' \
    "$1" "$ACTION" "$(clean "$2")" "$FROM" "$TO" "$STARTED" "$(date +%s)" "$(clean "${3:-}")" > "$STATUS.tmp" && mv "$STATUS.tmp" "$STATUS"
}
fail() { status error "$1" "$2"; echo "FOUT: $2" >&2; exit 1; }
wait_healthy() {
  # Docker's eigen healthcheck van het dashboard: de poort vanaf de host kan een 403 geven (Docker-IP's staan
  # bewust niet in 'Dashboard toegestaan vanaf'), dus een curl vanaf de host is geen betrouwbare controle.
  local cid st code
  for _ in $(seq 1 90); do
    cid=$(docker compose ps -q dashboard 2>/dev/null | head -1)
    if [ -n "$cid" ]; then
      st=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cid" 2>/dev/null)
      [ "$st" = healthy ] || [ "$st" = running ] && return 0
    else
      code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/healthz 2>/dev/null)
      [ "$code" = 200 ] || [ "$code" = 403 ] && return 0
    fi
    sleep 2
  done
  return 1
}
FROM=$(ver dashboard/app/version.py)
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
mkdir -p backups

case "$ACTION" in
update)
  status running "Nieuwe versie ophalen"
  mkdir -p "$TMP/src"
  if [ -n "$GITHUB_TOKEN" ]; then URL="https://api.github.com/repos/$GITHUB_REPO/tarball/$GITHUB_BRANCH"; AUTH=(-H "Authorization: Bearer $GITHUB_TOKEN")
  else URL="https://codeload.github.com/$GITHUB_REPO/tar.gz/refs/heads/$GITHUB_BRANCH"; AUTH=(); fi
  curl -fsSL "${AUTH[@]}" "$URL" | tar xz -C "$TMP/src" --strip-components=1 \
    || fail "Ophalen" "Downloaden van github.com/$GITHUB_REPO ($GITHUB_BRANCH) mislukt"
  [ -f "$TMP/src/docker-compose.yml" ] && [ -f "$TMP/src/dashboard/app/version.py" ] || fail "Ophalen" "De download ziet er niet uit als Homelab Proxy"
  TO=$(ver "$TMP/src/dashboard/app/version.py")
  status running "Back-up maken"
  mkdir -p authelia crowdsec/config
  tar czf "backups/backup-$(date +%Y%m%d-%H%M%S).tgz" --exclude=data/backups data authelia crowdsec/config traefik/letsencrypt .env secrets \
    || fail "Back-up" "Back-up maken mislukt; er is niets gewijzigd"
  status running "Code vervangen"
  # gegevens en instellingen nooit overschrijven
  (cd "$TMP/src" && rm -rf data authelia logs crowdsec/config crowdsec/data secrets .env traefik/letsencrypt traefik/dynamic/managed.yml)
  tar -C "$TMP/src" -cf - . | tar -C "$APP_DIR" -xf - || fail "Code vervangen" "Bestanden kopiëren mislukt"
  chmod +x scripts/*.sh
  status running "Containers herbouwen en herstarten (kan enkele minuten duren)"
  SKIP_BACKUP=1 bash scripts/update.sh >"$TMP/update.log" 2>&1 || fail "Containers" "Herbouwen mislukt: $(tail -3 "$TMP/update.log" | tr '\n' ' ')"
  status running "Wachten tot het dashboard antwoordt"
  wait_healthy || fail "Controle" "Dashboard antwoordt niet na de update. Kijk met: docker compose logs dashboard"
  TO=$(ver dashboard/app/version.py)
  status ok "Klaar" "Bijgewerkt van ${FROM:-?} naar ${TO:-?}"
  ;;
restore)
  [[ "$ARG" =~ ^backup-[0-9]{8}-[0-9]{6}\.tgz$ ]] || fail "Controle" "Ongeldige back-upnaam"
  F="data/backups/$ARG"; [ -f "$F" ] || fail "Controle" "Back-up niet gevonden: $ARG"
  status running "Back-up controleren"
  tar tzf "$F" >"$TMP/names" 2>/dev/null && tar tvzf "$F" >"$TMP/types" 2>/dev/null || fail "Controle" "Back-up is beschadigd"
  if grep -qE '^[lhbcp]' "$TMP/types"; then fail "Controle" "Back-up bevat koppelingen of speciale bestanden en wordt geweigerd"; fi
  if grep -vE '^(\./)?(data/|authelia/|traefik/letsencrypt/|secrets/|\.env$)' "$TMP/names" | grep -q .; then fail "Controle" "Back-up bevat onverwachte bestanden"; fi
  if grep -qE '(^|/)\.\.(/|$)|^/' "$TMP/names"; then fail "Controle" "Back-up bevat onveilige paden"; fi
  grep -qE '^(\./)?data/dashboard\.db$' "$TMP/names" || fail "Controle" "Dit is geen back-up van Homelab Proxy"
  status running "Veiligheidskopie van de huidige situatie maken"
  mkdir -p authelia crowdsec/config
  tar czf "backups/pre-restore-$(date +%Y%m%d-%H%M%S).tgz" --exclude=data/backups data authelia crowdsec/config traefik/letsencrypt .env secrets \
    || fail "Back-up" "Veiligheidskopie maken mislukt; er is niets gewijzigd"
  status running "Containers stoppen"
  docker compose stop dashboard gate authelia traefik >/dev/null 2>&1 || true
  status running "Bestanden terugzetten"
  rm -f data/dashboard.db-wal data/dashboard.db-shm authelia/db.sqlite3-wal authelia/db.sqlite3-shm
  tar xzf "$F" -C "$APP_DIR" --no-same-owner || { docker compose up -d >/dev/null 2>&1; fail "Terugzetten" "Uitpakken mislukt; de oude situatie is bewaard in backups/pre-restore-*.tgz"; }
  chmod 600 .env 2>/dev/null; chmod 700 data secrets 2>/dev/null; chmod 600 secrets/transip.key 2>/dev/null
  status running "Containers starten"
  docker compose up -d >"$TMP/up.log" 2>&1 || fail "Containers" "Starten mislukt: $(tail -3 "$TMP/up.log" | tr '\n' ' ')"
  wait_healthy || fail "Controle" "Dashboard antwoordt niet na het terugzetten. Kijk met: docker compose logs dashboard"
  TO=$(ver dashboard/app/version.py)
  status ok "Klaar" "Hersteld vanuit $ARG"
  ;;
*) fail "Controle" "Onbekende actie: $ACTION" ;;
esac
