#!/usr/bin/env bash
# Draai dit op een Proxmox-node (als root). Maakt een Debian-LXC klaar voor Docker.
#
#   bash create-lxc.sh [CTID] [IP/CIDR] [GATEWAY] [STORAGE] [BRIDGE]
#   bash create-lxc.sh 150 192.168.2.150/24 192.168.2.1 local-lvm vmbr0
#
# Gebruik een VAST IP: de MikroTik moet poort 80/443 naar dit adres doorsturen.
set -euo pipefail

CTID="${1:-150}"
IPCIDR="${2:-192.168.2.150/24}"
GW="${3:-192.168.2.1}"
STORAGE="${4:-local-lvm}"
BRIDGE="${5:-vmbr0}"
HOSTNAME="homelab-proxy"
TPL_STORAGE="local"

command -v pct >/dev/null || { echo "Dit script moet op een Proxmox-node draaien."; exit 1; }
if pct status "$CTID" &>/dev/null; then echo "CT $CTID bestaat al."; exit 1; fi

echo ">> Template zoeken…"
pveam update >/dev/null
TPL=$(pveam available --section system | awk '{print $2}' | grep -E '^debian-1[23]-standard' | sort -V | tail -1)
[ -n "$TPL" ] || { echo "Geen Debian-template gevonden"; exit 1; }
if ! pveam list "$TPL_STORAGE" | grep -q "$TPL"; then
  echo ">> Downloaden: $TPL"
  pveam download "$TPL_STORAGE" "$TPL"
fi

read -rsp "Root-wachtwoord voor de container: " PW; echo

echo ">> Container $CTID aanmaken…"
pct create "$CTID" "$TPL_STORAGE:vztmpl/$TPL" \
  --hostname "$HOSTNAME" \
  --cores 2 --memory 1024 --swap 512 \
  --rootfs "$STORAGE:8" \
  --net0 "name=eth0,bridge=$BRIDGE,ip=$IPCIDR,gw=$GW" \
  --nameserver "$GW" \
  --unprivileged 1 \
  --features nesting=1,keyctl=1 \
  --onboot 1 \
  --password "$PW" \
  --tags "proxy;docker"

pct start "$CTID"
sleep 5

echo ">> Docker installeren in de container…"
pct exec "$CTID" -- bash -c "apt-get update -qq && apt-get install -y -qq curl ca-certificates >/dev/null && curl -fsSL https://get.docker.com | sh"

echo
echo "Klaar. Container $CTID draait op ${IPCIDR%/*}."
echo "Volgende stap: kopieer de map 'homelab-proxy' naar /opt in de container, bijv.:"
echo "  scp -r homelab-proxy root@${IPCIDR%/*}:/opt/"
echo "en draai daar:  bash /opt/homelab-proxy/scripts/install.sh"
