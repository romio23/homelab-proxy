#!/usr/bin/env bash
# =============================================================================
#  Homelab Proxy — installer voor Proxmox VE
#  Traefik + dashboard (TransIP DNS, Let's Encrypt wildcards, Proxmox-koppeling)
#
#  Installeren (op een Proxmox-node, als root):
#    bash -c "$(curl -fsSL https://raw.githubusercontent.com/romio23/homelab-proxy/main/scripts/homelab-proxy.sh)"
#
#  Bijwerken van een bestaande container:
#    bash -c "$(curl -fsSL https://raw.githubusercontent.com/romio23/homelab-proxy/main/scripts/homelab-proxy.sh)" -- update 150
#
#  Cloudflare koppelen aan een bestaande installatie:
#    bash homelab-proxy.sh cloudflare 150
#
#  Zonder GitHub, vanaf een lokale zip of map:
#    SOURCE=/root/homelab-proxy.zip bash homelab-proxy.sh
# =============================================================================
set -Eeuo pipefail

# ---- pas dit één keer aan naar je eigen repository ----
GITHUB_REPO="${GITHUB_REPO:-romio23/homelab-proxy}"
GITHUB_BRANCH="${GITHUB_BRANCH:-main}"
SOURCE="${SOURCE:-}"          # optioneel: lokaal .zip/.tar.gz of map
GITHUB_TOKEN="${GITHUB_TOKEN:-}"  # alleen nodig bij een privé-repo (fine-grained token, Contents: Read-only)

APP="Homelab Proxy"
APP_DIR="/opt/homelab-proxy"
TITLE="$APP installer"

# ---------------------------------------------------------------- uiterlijk
RD=$'\033[01;31m'; GN=$'\033[1;92m'; YW=$'\033[33m'; BL=$'\033[36m'; CL=$'\033[m'; BLD=$'\033[1m'
CM="${GN}✔${CL}"; CROSS="${RD}✖${CL}"; INFO="${YW}●${CL}"
SPIN_PID=""

msg_info() { printf "  %s %s..." "$INFO" "$1"; spinner & SPIN_PID=$!; }
msg_ok()   { stop_spin; printf "\r\033[K  %s %s\n" "$CM" "$1"; }
msg_warn() { stop_spin; printf "\r\033[K  %s ${YW}%s${CL}\n" "$INFO" "$1"; }
msg_error(){ stop_spin; printf "\r\033[K  %s ${RD}%s${CL}\n" "$CROSS" "$1"; }
spinner()  { local f='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏' i=0; while :; do printf "\b%s" "${f:i++%10:1}"; sleep .1; done; }
stop_spin(){ if [ -n "$SPIN_PID" ]; then kill "$SPIN_PID" 2>/dev/null || true; wait "$SPIN_PID" 2>/dev/null || true; SPIN_PID=""; fi; }

TMPDIR_HP=""
cleanup() { stop_spin; [ -n "$TMPDIR_HP" ] && rm -rf "$TMPDIR_HP"; }
CT_CREATED=0
on_error() {
  local c=$?
  msg_error "Fout op regel $1 (code $c): $2"
  echo -e "\n  Laatste regels uit de log:"
  tail -n 6 "$LOG" 2>/dev/null | sed 's/^/    /'
  if [ "$CT_CREATED" = 1 ] && [ -n "${CTID:-}" ]; then
    echo -e "\n  ${YW}Mislukte container $CTID wordt opgeruimd...${CL}"
    pct stop "$CTID" >/dev/null 2>&1 || true
    pct destroy "$CTID" --purge >/dev/null 2>&1 && echo -e "  ${CM} Container $CTID verwijderd" || echo -e "  ${CROSS} Ruim zelf op met: pct destroy $CTID"
  fi
  echo -e "\n  Volledige log: ${BL}${LOG:-geen}${CL}"
  exit "$c"
}
trap cleanup EXIT
trap 'on_error $LINENO "$BASH_COMMAND"' ERR

LOG="/tmp/homelab-proxy-install.log"; : > "$LOG"
run() { "$@" >>"$LOG" 2>&1; }                 # stil uitvoeren, output naar log
ct()  { pct exec "$CTID" -- bash -c "$1" >>"$LOG" 2>&1; }

header() {
  clear 2>/dev/null || true
  cat <<EOF
${BL}${BLD}
   _   _                      _       _       ____
  | | | | ___  _ __ ___   ___| | __ _| |__   |  _ \ _ __ _____  ___   _
  | |_| |/ _ \| '_ \` _ \ / _ \ |/ _\` | '_ \  | |_) | '__/ _ \ \/ / | | |
  |  _  | (_) | | | | | |  __/ | (_| | |_) | |  __/| | | (_) >  <| |_| |
  |_| |_|\___/|_| |_| |_|\___|_|\__,_|_.__/  |_|   |_|  \___/_/\_\\__, |
                                                                  |___/
${CL}  Traefik + dashboard · TransIP · Let's Encrypt · Proxmox
EOF
  echo
}

# ---------------------------------------------------------------- controles
preflight() {
  [ "$(id -u)" -eq 0 ] || { msg_error "Draai dit script als root"; trap - ERR; exit 1; }
  command -v pct >/dev/null && command -v pveversion >/dev/null || { msg_error "Dit script draait alleen op een Proxmox VE-node"; trap - ERR; exit 1; }
  command -v whiptail >/dev/null || { apt-get install -y whiptail >/dev/null; }
  check_repo
}

check_repo() {
  if [ -z "$SOURCE" ] && [[ "$GITHUB_REPO" == JOUWNAAM/* ]]; then
    msg_error "GITHUB_REPO staat nog op de voorbeeldwaarde. Pas het script aan of gebruik SOURCE=/pad/naar/homelab-proxy.zip"
    trap - ERR; exit 1
  fi
}

# ---------------------------------------------------------------- dialogen
wt_input() { whiptail --backtitle "$TITLE" --title "$1" --inputbox "$2" 10 70 "$3" 3>&1 1>&2 2>&3; }
wt_pass()  { whiptail --backtitle "$TITLE" --title "$1" --passwordbox "$2" 10 70 3>&1 1>&2 2>&3; }
wt_yesno() { whiptail --backtitle "$TITLE" --title "$1" --yesno "$2" 12 70; }
abort()    { echo -e "\n  ${YW}Afgebroken.${CL}"; exit 0; }

pick_from() { # titel, tekst, items...
  local t="$1" txt="$2"; shift 2
  local opts=() first=1
  for i in "$@"; do opts+=("$i" "" "$([ $first = 1 ] && echo ON || echo OFF)"); first=0; done
  whiptail --backtitle "$TITLE" --title "$t" --radiolist "$txt" 16 70 6 "${opts[@]}" 3>&1 1>&2 2>&3
}

valid_cidr() { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$ ]]; }
valid_ip()   { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; }

ask_settings() {
  local next; next=$(pvesh get /cluster/nextid)
  mapfile -t STORAGES < <(pvesm status -content rootdir | awk 'NR>1 && $3=="active"{print $1}')
  mapfile -t TSTORAGES < <(pvesm status -content vztmpl | awk 'NR>1 && $3=="active"{print $1}')
  BRIDGES=(); for b in /sys/class/net/vmbr*; do [ -e "$b" ] && BRIDGES+=("${b##*/}"); done
  [ ${#STORAGES[@]} -gt 0 ] || { msg_error "Geen storage gevonden die containers kan opslaan"; trap - ERR; exit 1; }
  [ ${#BRIDGES[@]} -gt 0 ] || BRIDGES=(vmbr0)

  whiptail --backtitle "$TITLE" --title "$APP" --msgbox \
"Dit maakt een nieuwe LXC-container met Docker aan en start daarin:

  • Traefik (poort 80/443) met Let's Encrypt via TransIP
  • het dashboard (poort 8080, alleen LAN)

Houd bij de hand:
  • je TransIP-loginnaam + private key (als bestand op deze node)
  • een vrij, vast IP-adres voor de container" 16 70

  if whiptail --backtitle "$TITLE" --title "Instellingen" --yes-button "Standaard" --no-button "Geavanceerd" \
       --yesno "Standaard: 2 cores, 1,5 GB RAM, 8 GB schijf, unprivileged.\nGeavanceerd: alles zelf kiezen." 10 70; then
    ADV=0
  else
    ADV=1
  fi

  CTID=$(wt_input "Container-ID" "ID voor de nieuwe container:" "$next") || abort
  pct status "$CTID" &>/dev/null && { msg_error "Container $CTID bestaat al"; trap - ERR; exit 1; }
  HN=$(wt_input "Hostnaam" "Hostnaam van de container:" "homelab-proxy") || abort

  CORES=2; RAM=1536; DISK=8
  if [ "$ADV" = 1 ]; then
    CORES=$(wt_input "CPU" "Aantal cores:" "$CORES") || abort
    RAM=$(wt_input "Geheugen" "RAM in MB:" "$RAM") || abort
    DISK=$(wt_input "Schijf" "Schijfgrootte in GB:" "$DISK") || abort
  fi

  if [ ${#STORAGES[@]} -eq 1 ]; then STORAGE=${STORAGES[0]}; else
    STORAGE=$(pick_from "Storage" "Waar komt de container-schijf?" "${STORAGES[@]}") || abort; fi
  if [ ${#TSTORAGES[@]} -le 1 ]; then TPL_STORAGE=${TSTORAGES[0]:-local}; else
    TPL_STORAGE=$(pick_from "Template-storage" "Waar staan/komen LXC-templates?" "${TSTORAGES[@]}") || abort; fi
  if [ ${#BRIDGES[@]} -eq 1 ]; then BRIDGE=${BRIDGES[0]}; else
    BRIDGE=$(pick_from "Netwerk" "Welke bridge?" "${BRIDGES[@]}") || abort; fi

  VLAN=""
  if [ "$ADV" = 1 ]; then VLAN=$(wt_input "VLAN" "VLAN-tag (leeg = geen):" "") || abort; fi

  while :; do
    IPCIDR=$(wt_input "IP-adres" "Vast IP met netmask voor de container\n(de router stuurt 80/443 hierheen):" "192.168.2.150/24") || abort
    valid_cidr "$IPCIDR" && break
    whiptail --backtitle "$TITLE" --msgbox "Ongeldig, gebruik bijv. 192.168.2.150/24" 8 50
  done
  local gw_guess; gw_guess="$(echo "$IPCIDR" | cut -d/ -f1 | awk -F. '{print $1"."$2"."$3".1"}')"
  while :; do
    GW=$(wt_input "Gateway" "Gateway (router):" "$gw_guess") || abort
    valid_ip "$GW" && break
  done
  DNS=$(wt_input "DNS-server" "DNS-server voor de container (bijv. je router of Pi-hole):" "$GW") || abort

  # --- app-instellingen
  ACME_EMAIL=$(wt_input "Let's Encrypt" "E-mailadres voor Let's Encrypt (meldingen over certificaten):" "") || abort
  TRANSIP_LOGIN=$(wt_input "TransIP" "Je TransIP-loginnaam (niet je e-mailadres):" "") || abort
  while :; do
    KEYFILE=$(wt_input "TransIP private key" "Pad naar het key-bestand op DEZE Proxmox-node\n(leeg laten = later zelf in de container zetten):" "/root/transip.key") || abort
    [ -z "$KEYFILE" ] || [ -f "$KEYFILE" ] && break
    whiptail --backtitle "$TITLE" --msgbox "Bestand niet gevonden: $KEYFILE" 8 60
  done
  if [ -n "$KEYFILE" ] && ! grep -q "PRIVATE KEY" "$KEYFILE"; then
    wt_yesno "Let op" "Dit bestand lijkt geen private key te bevatten. Toch gebruiken?" || abort
  fi

  STAGING=0
  wt_yesno "Testmodus" "Eerst testen met Let's Encrypt STAGING?\n\nAanbevolen bij de eerste keer: geen rate limits, maar de certificaten zijn nog niet vertrouwd in je browser. Later omzetten kan in .env." && STAGING=1

  ask_cloudflare || abort

  ADMIN_PW=$(wt_pass "Dashboard-wachtwoord" "Wachtwoord voor het dashboard (leeg = willekeurig genereren):") || abort
  PW_GENERATED=0
  [ -n "$ADMIN_PW" ] || { ADMIN_PW=$(openssl rand -base64 18 | tr -d '/+=' | head -c 20); PW_GENERATED=1; }

  ROOT_PW=$(openssl rand -base64 24 | tr -d '/+=' | head -c 24)

  local src="github.com/$GITHUB_REPO ($GITHUB_BRANCH)"; [ -n "$SOURCE" ] && src="$SOURCE"
  wt_yesno "Samenvatting" \
"Container:  $CTID ($HN), ${CORES} cores, ${RAM} MB, ${DISK} GB op $STORAGE
Netwerk:    $IPCIDR via $GW op $BRIDGE${VLAN:+ (VLAN $VLAN)}
DNS:        $DNS
TransIP:    $TRANSIP_LOGIN, key: ${KEYFILE:-later}
Certificaten: $([ $STAGING = 1 ] && echo 'STAGING (test)' || echo 'productie')
Cloudflare: $([ -n "$CF_API_TOKEN" ] && echo "ja$([ -n "$CF_TUNNEL_TOKEN" ] && echo ' + tunnel')" || echo 'nee')
Bron:       $src

Doorgaan?" 18 76 || abort
}

ask_cloudflare() {
  CF_API_TOKEN=""; CF_TUNNEL_TOKEN=""; COMPOSE_PROFILES=""
  wt_yesno "Cloudflare" "Cloudflare koppelen? (optioneel, kan ook later met:  $0 cloudflare <CTID>)\n\nNodig voor de Cloudflare-proxy, Cloudflare Tunnel en Cloudflare Access.\nDe DNS van het domein moet dan bij Cloudflare staan." || return 0
  CF_API_TOKEN=$(wt_pass "Cloudflare API-token" "API-token (rechten: zie README):") || return 1
  CF_TUNNEL_TOKEN=$(wt_pass "Cloudflare Tunnel" "Tunnel-token (Zero Trust → Networks → Tunnels → cloudflared).\nLeeg laten = geen tunnel:") || return 1
  [ -n "$CF_TUNNEL_TOKEN" ] && COMPOSE_PROFILES=cloudflare
  return 0
}

# ---------------------------------------------------------------- broncode
fetch_source() { # $1 = doelmap op de host
  local dst="$1"
  if [ -n "$SOURCE" ]; then
    if [ -d "$SOURCE" ]; then cp -a "$SOURCE/." "$dst/"
    elif [[ "$SOURCE" == *.zip ]]; then
      command -v unzip >/dev/null || run apt-get install -y unzip
      local x; x=$(mktemp -d -p "$TMPDIR_HP"); unzip -q "$SOURCE" -d "$x"
      local top; top=$(find "$x" -mindepth 1 -maxdepth 1 -type d | head -1)
      cp -a "${top:-$x}/." "$dst/"
    else tar xzf "$SOURCE" -C "$dst" --strip-components=1; fi
  else
    if [ -n "$GITHUB_TOKEN" ]; then
      curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" "https://api.github.com/repos/$GITHUB_REPO/tarball/$GITHUB_BRANCH" | tar xz -C "$dst" --strip-components=1 \
        || { msg_error "Downloaden met GITHUB_TOKEN mislukt: controleer het token, de repo-naam en of het token Contents: Read-only heeft"; trap - ERR; exit 1; }
    else
      curl -fsSL "https://codeload.github.com/$GITHUB_REPO/tar.gz/refs/heads/$GITHUB_BRANCH" | tar xz -C "$dst" --strip-components=1 \
        || { msg_error "Downloaden van github.com/$GITHUB_REPO mislukt. Is de repo privé? Zet dan GITHUB_TOKEN=... (zie README)"; trap - ERR; exit 1; }
    fi
  fi
  [ -f "$dst/docker-compose.yml" ] || { msg_error "Geen docker-compose.yml gevonden in de bron"; trap - ERR; exit 1; }
}

store_token() { # bewaar GITHUB_TOKEN in de .env van de container (voor updateknop en updatecontrole)
  [ -n "$GITHUB_TOKEN" ] || return 0
  printf 'GITHUB_TOKEN=%s\n' "$GITHUB_TOKEN" > "$TMPDIR_HP/gh.env"
  pct push "$CTID" "$TMPDIR_HP/gh.env" /tmp/gh.env --perms 600
  ct "cd $APP_DIR && sed -i '/^GITHUB_TOKEN=/d' .env && cat /tmp/gh.env >> .env && chmod 600 .env; rm -f /tmp/gh.env"
}

push_dir() { # host-map → container-map (via tar, behoudt rechten)
  local tgz="$TMPDIR_HP/src.tgz"
  tar czf "$tgz" -C "$1" .
  pct push "$CTID" "$tgz" /tmp/hp-src.tgz
  ct "mkdir -p '$2' && tar xzf /tmp/hp-src.tgz -C '$2' && rm /tmp/hp-src.tgz"
}

# ---------------------------------------------------------------- installatie
install() {
  header
  preflight
  ask_settings
  header
  TMPDIR_HP=$(mktemp -d)

  msg_info "Debian-template zoeken"
  run pveam update || true
  # Alleen templates voor de architectuur van DEZE node (amd64 op x86, arm64 op ARM)
  ARCH=$(dpkg --print-architecture 2>/dev/null || echo amd64)
  TPL=$(pveam available --section system | awk '{print $2}' \
        | grep -E "^debian-1[23]-standard_.*_${ARCH}\.tar\.(zst|gz|xz)$" | sort -V | tail -1 || true)
  [ -n "$TPL" ] || { msg_error "Geen Debian-template voor $ARCH gevonden"; trap - ERR; exit 1; }
  msg_ok "Template: $TPL"

  if ! pveam list "$TPL_STORAGE" | grep -q "$TPL"; then
    msg_info "Template downloaden"
    run pveam download "$TPL_STORAGE" "$TPL"
    msg_ok "Template gedownload"
  fi

  msg_info "Container $CTID aanmaken"
  local net="name=eth0,bridge=$BRIDGE,ip=$IPCIDR,gw=$GW${VLAN:+,tag=$VLAN}"
  run pct create "$CTID" "$TPL_STORAGE:vztmpl/$TPL" \
    --hostname "$HN" --cores "$CORES" --memory "$RAM" --swap 512 \
    --rootfs "$STORAGE:$DISK" --net0 "$net" --nameserver "$DNS" \
    --unprivileged 1 --features nesting=1,keyctl=1 --onboot 1 \
    --password "$ROOT_PW" --tags "proxy;docker" \
    --description "Homelab Proxy — dashboard: http://${IPCIDR%/*}:8080"
  CT_CREATED=1
  msg_ok "Container $CTID aangemaakt"

  msg_info "Container starten"
  run pct start "$CTID"
  for _ in $(seq 1 30); do
    pct exec "$CTID" -- getent hosts deb.debian.org >/dev/null 2>&1 && break
    sleep 2
  done
  pct exec "$CTID" -- getent hosts deb.debian.org >/dev/null 2>&1 || { msg_error "Container heeft geen internet/DNS. Controleer IP, gateway en DNS."; trap - ERR; exit 1; }
  msg_ok "Container draait en heeft internet"

  msg_info "Systeem bijwerken"
  ct "export DEBIAN_FRONTEND=noninteractive; apt-get update -q && apt-get -y -q upgrade && apt-get install -y -q curl ca-certificates openssl"
  ct "ln -sf /usr/share/zoneinfo/Europe/Amsterdam /etc/localtime"
  msg_ok "Systeem bijgewerkt"

  msg_info "Docker installeren"
  ct "curl -fsSL https://get.docker.com | sh"
  ct "systemctl enable --now docker"
  msg_ok "Docker geïnstalleerd ($(pct exec "$CTID" -- docker --version | awk '{print $3}' | tr -d ,))"

  msg_info "$APP ophalen"
  mkdir -p "$TMPDIR_HP/src"
  fetch_source "$TMPDIR_HP/src"
  push_dir "$TMPDIR_HP/src" "$APP_DIR"
  msg_ok "$APP $(grep -ho '[0-9][0-9.]*' "$TMPDIR_HP/src/dashboard/app/version.py" 2>/dev/null | head -1) geplaatst in $APP_DIR"

  msg_info "Configuratie schrijven"
  local ca="https://acme-v02.api.letsencrypt.org/directory"
  [ "$STAGING" = 1 ] && ca="https://acme-staging-v02.api.letsencrypt.org/directory"
  umask 077
  cat > "$TMPDIR_HP/env" <<EOF
# Gegenereerd door de installer op $(date '+%Y-%m-%d %H:%M')
ACME_EMAIL=$ACME_EMAIL
ACME_CASERVER=$ca
TRANSIP_LOGIN=$TRANSIP_LOGIN
TRANSIP_READ_ONLY=false
ADMIN_USER=admin
ADMIN_PASSWORD=$ADMIN_PW
SECRET_KEY=$(openssl rand -hex 32)
ALLOWED_NETS=127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
TZ=Europe/Amsterdam
TRAEFIK_LOG_LEVEL=INFO
PUBLIC_IP=
CF_API_TOKEN=$CF_API_TOKEN
CF_TUNNEL_TOKEN=$CF_TUNNEL_TOKEN
COMPOSE_PROFILES=$COMPOSE_PROFILES
CF_READ_ONLY=false
CROWDSEC_BOUNCER_KEY=$(openssl rand -hex 24)
CROWDSEC_REG_TOKEN=$(openssl rand -hex 24)
EOF
  pct push "$CTID" "$TMPDIR_HP/env" "$APP_DIR/.env" --perms 600
  store_token
  ct "cd $APP_DIR && mkdir -p data authelia logs crowdsec/config crowdsec/data traefik/dynamic traefik/letsencrypt secrets && chmod 700 data secrets && chmod +x scripts/*.sh"
  if [ -n "$KEYFILE" ]; then
    pct push "$CTID" "$KEYFILE" "$APP_DIR/secrets/transip.key" --perms 600
  fi
  msg_ok "Configuratie geschreven"

  if [ -z "$KEYFILE" ]; then
    msg_warn "Geen TransIP-key opgegeven — de stack wordt nog niet gestart"
    finish 0
    return
  fi

  msg_info "Stack bouwen en starten (kan een paar minuten duren)"
  ct "cd $APP_DIR && docker compose up -d --build"
  ct "bash $APP_DIR/scripts/install-updater.sh" || true
  msg_ok "Stack draait"

  msg_info "Dashboard controleren"
  local ok=0
  for _ in $(seq 1 30); do
    code=$(pct exec "$CTID" -- curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/healthz 2>/dev/null || true)
    [ "$code" = 200 ] || [ "$code" = 403 ] && { ok=1; break; }
    sleep 2
  done
  if [ $ok = 1 ]; then msg_ok "Dashboard reageert"; else msg_warn "Dashboard reageert nog niet — kijk met: pct exec $CTID -- docker compose -f $APP_DIR/docker-compose.yml logs"; fi

  finish 1
}

finish() {
  local ip="${IPCIDR%/*}"
  echo
  echo -e "  ${GN}${BLD}$APP is geïnstalleerd!${CL}"
  echo
  echo -e "  Dashboard:          ${BL}http://$ip:8080${CL}"
  echo -e "  Gebruiker:          admin"
  # Een zelf gekozen wachtwoord ken je al: niet op het scherm (en in de terminalgeschiedenis) zetten
  if [ "${PW_GENERATED:-0}" = 1 ]; then
    echo -e "  Wachtwoord:         ${BLD}$ADMIN_PW${CL}  ${YW}(willekeurig aangemaakt — sla het nu op)${CL}"
  else
    echo -e "  Wachtwoord:         (zelf gekozen)"
  fi
  echo -e "  Traefik-dashboard:  ${BL}alleen op de LXC zelf${CL} (ssh -L 8081:127.0.0.1:8081 root@$ip)"
  echo -e "  Container root-pw:  $ROOT_PW"
  echo
  if [ "$1" = 0 ]; then
    echo -e "  ${YW}Nog te doen:${CL} zet je TransIP private key in de container en start de stack:"
    echo -e "    pct exec $CTID -- nano $APP_DIR/secrets/transip.key"
    echo -e "    pct exec $CTID -- bash -c 'cd $APP_DIR && docker compose up -d --build'"
    echo
  fi
  echo -e "  ${BLD}Volgende stappen${CL}"
  echo -e "   1. Stuur op de router TCP 80 en 443 door naar ${BLD}$ip${CL} (NIET 8080/8081)"
  echo -e "   2. Zet bij je TransIP API-key de IP-whitelist uit"
  echo -e "   3. Open het dashboard → Domeinen → je domeinen toevoegen"
  echo -e "   4. Proxmox koppelen met een API-token (zie README)"
  [ "${STAGING:-0}" = 1 ] && echo -e "   5. Werkt alles? Zet in .env ACME_CASERVER op productie, verwijder traefik/letsencrypt/acme.json en herstart"
  echo
  echo -e "  Bewaar deze gegevens; ze staan ook in $APP_DIR/.env in de container."
  echo -e "  Installatielog: $LOG"
  echo
}

# ---------------------------------------------------------------- update
update() {
  header
  CTID="${1:-}"
  [ -n "$CTID" ] || CTID=$(whiptail --backtitle "$TITLE" --inputbox "ID van de bestaande Homelab Proxy-container:" 9 60 3>&1 1>&2 2>&3) || abort
  [ "$(id -u)" -eq 0 ] || { msg_error "Draai dit als root"; trap - ERR; exit 1; }
  check_repo
  pct status "$CTID" &>/dev/null || { msg_error "Container $CTID bestaat niet"; trap - ERR; exit 1; }
  pct exec "$CTID" -- test -f "$APP_DIR/docker-compose.yml" || { msg_error "Geen $APP gevonden in container $CTID"; trap - ERR; exit 1; }
  TMPDIR_HP=$(mktemp -d)

  local oldv; oldv=$(pct exec "$CTID" -- sh -c "grep -ho '[0-9][0-9.]*' $APP_DIR/dashboard/app/version.py 2>/dev/null | head -1" 2>/dev/null || true)
  msg_info "Back-up maken"
  local ts; ts=$(date +%Y%m%d-%H%M%S)
  ct "cd $APP_DIR && mkdir -p backups && mkdir -p authelia crowdsec/config && tar czf backups/backup-$ts.tgz data authelia crowdsec/config traefik/letsencrypt .env secrets"
  msg_ok "Back-up: $APP_DIR/backups/backup-$ts.tgz"

  msg_info "Nieuwe versie ophalen"
  mkdir -p "$TMPDIR_HP/src"
  fetch_source "$TMPDIR_HP/src"
  # gegevens en instellingen nooit overschrijven
  rm -rf "$TMPDIR_HP/src/data" "$TMPDIR_HP/src/authelia" "$TMPDIR_HP/src/logs" "$TMPDIR_HP/src/crowdsec/config" "$TMPDIR_HP/src/crowdsec/data" "$TMPDIR_HP/src/secrets" "$TMPDIR_HP/src/.env" "$TMPDIR_HP/src/traefik/letsencrypt" "$TMPDIR_HP/src/traefik/dynamic/managed.yml"
  push_dir "$TMPDIR_HP/src" "$APP_DIR"
  ct "chmod +x $APP_DIR/scripts/*.sh"
  ct "bash $APP_DIR/scripts/install-updater.sh" || true     # knop 'Nu bijwerken' in het dashboard
  # nieuwe instellingen (leeg) toevoegen aan een oudere .env
  ct "cd $APP_DIR && for k in CF_API_TOKEN CF_TUNNEL_TOKEN COMPOSE_PROFILES CF_READ_ONLY GITHUB_TOKEN; do grep -q \"^\$k=\" .env || echo \"\$k=\" >> .env; done"
  store_token
  # sleutels voor CrowdSec genereren als ze nog ontbreken
  ct "cd $APP_DIR && for k in CROWDSEC_BOUNCER_KEY CROWDSEC_REG_TOKEN; do grep -qE \"^\$k=.+\" .env || { sed -i \"/^\$k=/d\" .env; echo \"\$k=\$(openssl rand -hex 24)\" >> .env; }; done; mkdir -p logs crowdsec/config crowdsec/data"
  local newv; newv=$(grep -ho '[0-9][0-9.]*' "$TMPDIR_HP/src/dashboard/app/version.py" 2>/dev/null | head -1 || true)
  msg_ok "Code bijgewerkt: versie ${oldv:-onbekend (ouder dan 1.0.0)} → ${newv:-onbekend} (data, .env en certificaten ongemoeid)"

  msg_info "Images bijwerken en herstarten"
  ct "cd $APP_DIR && docker compose pull traefik authelia crowdsec && docker compose up -d --build && docker image prune -f"
  msg_ok "Herstart"
  echo -e "\n  ${GN}Bijgewerkt naar versie ${newv:-?}.${CL} Dashboard: ${BL}http://$(pct exec "$CTID" -- hostname -I | awk '{print $1}'):8080${CL}\n"
}

# ---------------------------------------------------------------- cloudflare (bestaande installatie)
cloudflare_cmd() {
  header
  CTID="${1:-}"
  [ -n "$CTID" ] || CTID=$(whiptail --backtitle "$TITLE" --inputbox "ID van de bestaande Homelab Proxy-container:" 9 60 3>&1 1>&2 2>&3) || abort
  [ "$(id -u)" -eq 0 ] || { msg_error "Draai dit als root"; trap - ERR; exit 1; }
  pct status "$CTID" &>/dev/null || { msg_error "Container $CTID bestaat niet"; trap - ERR; exit 1; }
  pct exec "$CTID" -- test -f "$APP_DIR/.env" || { msg_error "Geen $APP gevonden in container $CTID"; trap - ERR; exit 1; }
  wt_yesno "Cloudflare" "Cloudflare-instellingen van container $CTID invullen of vervangen?" || abort
  CF_API_TOKEN=$(wt_pass "Cloudflare API-token" "API-token (leeg = Cloudflare uitzetten):") || abort
  CF_TUNNEL_TOKEN=""
  [ -n "$CF_API_TOKEN" ] && { CF_TUNNEL_TOKEN=$(wt_pass "Cloudflare Tunnel" "Tunnel-token (leeg = geen tunnel):") || abort; }
  COMPOSE_PROFILES=""; [ -n "$CF_TUNNEL_TOKEN" ] && COMPOSE_PROFILES=cloudflare
  TMPDIR_HP=$(mktemp -d); umask 077
  printf 'CF_API_TOKEN=%s\nCF_TUNNEL_TOKEN=%s\nCOMPOSE_PROFILES=%s\n' "$CF_API_TOKEN" "$CF_TUNNEL_TOKEN" "$COMPOSE_PROFILES" > "$TMPDIR_HP/cf.env"
  msg_info "Instellingen bijwerken"
  pct push "$CTID" "$TMPDIR_HP/cf.env" /tmp/cf.env --perms 600
  ct "cd $APP_DIR && grep -vE '^(CF_API_TOKEN|CF_TUNNEL_TOKEN|COMPOSE_PROFILES)=' .env > .env.new && cat /tmp/cf.env >> .env.new && grep -q '^CF_READ_ONLY=' .env.new || echo CF_READ_ONLY=false >> .env.new; mv .env.new .env && chmod 600 .env && rm -f /tmp/cf.env"
  msg_ok "Instellingen bijgewerkt"
  msg_info "Stack herstarten"
  ct "cd $APP_DIR && docker compose up -d --remove-orphans"
  [ -z "$CF_TUNNEL_TOKEN" ] && ct "docker rm -f cloudflared 2>/dev/null || true"
  msg_ok "Herstart$([ -n "$CF_TUNNEL_TOKEN" ] && echo ' (met cloudflared)')"
  echo -e "\n  Open het dashboard → ${BLD}Cloudflare${CL} om de tunnel en Access te controleren.\n"
}

# ---------------------------------------------------------------- start
case "${1:-install}" in
  install) install ;;
  update)  update "${2:-}" ;;
  cloudflare) cloudflare_cmd "${2:-}" ;;
  *) echo "Gebruik: $0 [install|update <CTID>|cloudflare <CTID>]"; trap - ERR; exit 1 ;;
esac
