import os
import secrets
from pathlib import Path


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


DATA_DIR = Path(_env("DATA_DIR", "./data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA_DIR / "dashboard.db"
DYNAMIC_DIR = Path(_env("DYNAMIC_DIR", "./traefik/dynamic"))
ACME_JSON = Path(_env("ACME_JSON", "./traefik/letsencrypt/acme.json"))
TRAEFIK_API = _env("TRAEFIK_API", "http://traefik:8080")

ADMIN_USER = _env("ADMIN_USER", "admin")
ADMIN_PASSWORD = _env("ADMIN_PASSWORD")

ALLOWED_NETS = [n.strip() for n in _env(
    "ALLOWED_NETS", "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1/128"
).split(",") if n.strip()]

TRANSIP_LOGIN = _env("TRANSIP_LOGIN")
TRANSIP_KEY_PATH = Path(_env("TRANSIP_KEY_PATH", "./secrets/transip.key"))
TRANSIP_READ_ONLY = _env("TRANSIP_READ_ONLY", "false").lower() in ("1", "true", "yes")
TRANSIP_API = _env("TRANSIP_API", "https://api.transip.nl/v6")

CERT_RESOLVER = "transip"          # standaard / TransIP-domeinen
CF_CERT_RESOLVER = "cloudflare"    # Cloudflare-domeinen

# --- Cloudflare (optioneel) ---
CF_API_TOKEN = _env("CF_API_TOKEN")
CF_TUNNEL_TOKEN = _env("CF_TUNNEL_TOKEN")
CF_API = _env("CF_API", "https://api.cloudflare.com/client/v4")
CF_READ_ONLY = _env("CF_READ_ONLY", "false").lower() in ("1", "true", "yes")
# Hoe cloudflared Traefik bereikt (containernaam op het docker-netwerk)
TUNNEL_ORIGIN = _env("TUNNEL_ORIGIN", "https://traefik:443")
# Docker-netwerk van de stack: verkeer uit de tunnel komt hiervandaan
DOCKER_SUBNET = _env("DOCKER_SUBNET", "172.30.0.0/24")
# Vast IP van de cloudflared-container: alleen dát adres mag tunnel-hosts bereiken
CF_TUNNEL_IP = _env("CF_TUNNEL_IP", "172.30.0.10")


def without_docker(nets: list[str]) -> list[str]:
    """LAN-netwerken zonder het docker-subnet (daar komt ook docker-proxy-verkeer van buiten vandaan)."""
    import ipaddress
    dock = ipaddress.ip_network(DOCKER_SUBNET, strict=False)
    out = []
    for n in nets:
        net = ipaddress.ip_network(n, strict=False)
        if net.version == dock.version and net.overlaps(dock):
            if dock.subnet_of(net):
                out += [str(x) for x in net.address_exclude(dock)]
            # net valt helemaal binnen het docker-subnet: weglaten
        else:
            out.append(str(net))
    return out
# Markering op DNS-records die het dashboard zelf beheert
CF_MARK = "managed-by:homelab-proxy"
CF_ACCESS_PREFIX = "homelab-proxy: "

# Cloudflare-IP-ranges (https://www.cloudflare.com/ips/) — worden ook live opgehaald
CF_IPS_FALLBACK = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
]

EXPOSE_MODES = {
    "direct": "Direct (poort 443 op je router)",
    "cf_proxy": "Cloudflare-proxy (oranje wolkje)",
    "cf_tunnel": "Cloudflare Tunnel (geen open poort)",
}

# Achtergrondtaken (seconden)
HEALTH_INTERVAL = int(_env("HEALTH_INTERVAL", "60"))
PVE_SYNC_INTERVAL = int(_env("PVE_SYNC_INTERVAL", "120"))
DDNS_INTERVAL = int(_env("DDNS_INTERVAL", "300"))


def secret_key() -> str:
    key = _env("SECRET_KEY")
    if key:
        return key
    f = DATA_DIR / ".secret_key"
    if f.exists():
        return f.read_text().strip()
    key = secrets.token_urlsafe(48)
    f.write_text(key)
    try:
        f.chmod(0o600)
    except OSError:
        pass
    return key


# Poorten/doelen die je normaal NOOIT naar buiten zet
SENSITIVE_PORTS = {
    22: "SSH",
    23: "Telnet",
    2375: "Docker API (onbeveiligd)",
    2376: "Docker API",
    3389: "RDP",
    5000: "Synology DSM",
    5001: "Synology DSM (HTTPS)",
    8006: "Proxmox VE webinterface",
    8007: "Proxmox Backup Server",
    8080: "dit dashboard (als het doel de proxy zelf is)",
    8081: "Traefik-dashboard",
    8291: "MikroTik Winbox",
    8728: "MikroTik API",
    8729: "MikroTik API-SSL",
}
