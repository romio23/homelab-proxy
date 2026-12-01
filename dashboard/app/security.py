"""Beveiliging (dashboard-kant): instellingen voor de gate, blacklists, GeoIP-database en CrowdSec-beheer."""
import gzip
import ipaddress
import json
import os
import re
import secrets
import tempfile
import time
from datetime import date, timedelta
from pathlib import Path

import httpx

from . import config, db
from .ipset import public_cidrs

SEC_DIR = Path(os.environ.get("SECURITY_DIR", str(config.DATA_DIR / "security")))
LAPI = os.environ.get("CROWDSEC_LAPI", "http://crowdsec:8080").rstrip("/")
REG_TOKEN = os.environ.get("CROWDSEC_REG_TOKEN", "")
GATE_URL = os.environ.get("GATE_URL", "http://gate:8090").rstrip("/")
CROWDSEC_GEO = Path(os.environ.get("CROWDSEC_GEOIP", "/crowdsec-data/GeoLite2-City.mmdb"))
ACCESS_LOG = Path(os.environ.get("TRAEFIK_ACCESS_LOG", "/logs/access.log"))
ACCESS_LOG_MAX = 50 * 1024 * 1024

for sub in ("", "lists", "geoip"):
    (SEC_DIR / sub).mkdir(parents=True, exist_ok=True)

LISTS = {
    "spamhaus-drop": {
        "name": "Spamhaus DROP",
        "desc": "Netwerken die volledig in handen zijn van criminelen (Spamhaus Don't Route Or Peer).",
        "urls": ["https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"],
    },
    "firehol-level1": {
        "name": "FireHOL level 1",
        "desc": "Brede, veilige lijst van bekende aanvallers en botnets (weinig vals-positieven).",
        "urls": ["https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"],
    },
}

DEFAULTS = {
    "sec_enabled": "0",
    "sec_crowdsec": "1",
    "sec_country_mode": "off",          # off | block | allow
    "sec_countries": "",
    "sec_allow_unknown": "1",
    "sec_allow": "",
    "sec_deny": "",
    "sec_lists": "spamhaus-drop,firehol-level1",
}

# EU + EER + VK + Zwitserland, handig als snelkeuze
EUROPE = ["AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU",
          "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE", "IS", "LI", "NO", "CH", "GB"]


class SecError(Exception):
    pass


# ---------------- instellingen ----------------
def get(k: str) -> str:
    v = db.get_setting(k)
    return DEFAULTS.get(k, "") if v is None else v


def _nets(text: str, field: str) -> list[str]:
    out = []
    for p in re.split(r"[,\s;]+", text or ""):
        if not p:
            continue
        try:
            out.append(str(ipaddress.ip_network(p, strict=False)))
        except ValueError:
            raise SecError(f"{field}: ongeldig IP of netwerk '{p}'") from None
    return out


def settings() -> dict:
    return {
        "enabled": get("sec_enabled") == "1",
        "crowdsec": get("sec_crowdsec") == "1",
        "country_mode": get("sec_country_mode"),
        "countries": [c for c in get("sec_countries").split(",") if c],
        "allow_unknown": get("sec_allow_unknown") == "1",
        "allow": [n for n in get("sec_allow").split(",") if n],
        "deny": [n for n in get("sec_deny").split(",") if n],
        "lists": [n for n in get("sec_lists").split(",") if n],
    }


def save(data: dict) -> None:
    if "enabled" in data:
        db.set_setting("sec_enabled", "1" if data["enabled"] else "0")
    if "crowdsec" in data:
        db.set_setting("sec_crowdsec", "1" if data["crowdsec"] else "0")
    if "country_mode" in data:
        if data["country_mode"] not in ("off", "block", "allow"):
            raise SecError("Ongeldige landmodus")
        db.set_setting("sec_country_mode", data["country_mode"])
    if "countries" in data:
        cc = sorted({c.strip().upper() for c in data["countries"] if re.match(r"^[A-Za-z]{2}$", c.strip())})
        db.set_setting("sec_countries", ",".join(cc))
    if "allow_unknown" in data:
        db.set_setting("sec_allow_unknown", "1" if data["allow_unknown"] else "0")
    if "allow" in data:
        db.set_setting("sec_allow", ",".join(_nets(data["allow"], "Altijd toestaan")))
    if "deny" in data:
        deny = _nets(data["deny"], "Altijd blokkeren")
        for n in deny:
            if not ipaddress.ip_network(n).is_global:
                raise SecError(f"{n} is een privé-adres; dat blokkeren heeft geen zin (LAN mag altijd)")
        db.set_setting("sec_deny", ",".join(deny))
    if "lists" in data:
        db.set_setting("sec_lists", ",".join(n for n in data["lists"] if n in LISTS))
    s = settings()
    if s["enabled"] and s["country_mode"] == "allow" and not s["countries"]:
        raise SecError("Kies minstens één land bij 'Alleen deze landen toestaan', anders kan niemand erin")


def add_to(kind: str, ip: str) -> None:
    key = {"allow": "sec_allow", "deny": "sec_deny"}[kind]
    cur = [n for n in get(key).split(",") if n]
    new = _nets(ip, "IP")
    db.set_setting(key, ",".join(dict.fromkeys(cur + new)))
    if kind == "deny":
        for n in new:
            if not ipaddress.ip_network(n).is_global:
                db.set_setting(key, ",".join(cur))
                raise SecError("Een privé-adres kun je niet blokkeren")


def write_gate_config(trusted_lan: list[str], trusted_proxies: list[str]) -> None:
    s = settings()
    cfg = {
        "enabled": s["enabled"], "crowdsec": s["crowdsec"],
        "country_mode": s["country_mode"], "countries": s["countries"], "allow_unknown_country": s["allow_unknown"],
        "allow": s["allow"], "deny": s["deny"], "lists": s["lists"],
        "trusted_lan": trusted_lan, "trusted_proxies": trusted_proxies,
    }
    text = json.dumps(cfg, indent=1)
    p = SEC_DIR / "config.json"
    if p.exists() and p.read_text() == text:
        return
    fd, tmp = tempfile.mkstemp(dir=SEC_DIR, prefix=".config.", suffix=".tmp")
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, p)


# ---------------- blacklists & GeoIP ----------------
async def update_lists(force: bool = False) -> list[str]:
    out = []
    for key in settings()["lists"]:
        meta = LISTS[key]
        p = SEC_DIR / "lists" / f"{key}.txt"
        if not force and p.exists() and time.time() - p.stat().st_mtime < 20 * 3600:
            continue
        cidrs = []
        try:
            async with httpx.AsyncClient(timeout=60, follow_redirects=True) as c:
                for u in meta["urls"]:
                    r = await c.get(u, headers={"User-Agent": "homelab-proxy"})
                    r.raise_for_status()
                    cidrs += public_cidrs(r.text)
        except httpx.HTTPError as e:
            out.append(f"{meta['name']}: downloaden mislukt ({e})")
            db.log("error", "beveiliging", out[-1])
            continue
        if not cidrs:
            out.append(f"{meta['name']}: lijst leeg, oude versie behouden")
            continue
        p.write_text("\n".join(cidrs) + "\n")
        out.append(f"{meta['name']}: {len(cidrs)} netwerken")
        db.log("info", "beveiliging", f"Blacklist bijgewerkt: {out[-1]}")
    return out


def lists_info() -> list[dict]:
    on = settings()["lists"]
    res = []
    for key, meta in LISTS.items():
        p = SEC_DIR / "lists" / f"{key}.txt"
        res.append({"key": key, "name": meta["name"], "desc": meta["desc"], "enabled": key in on,
                    "updated": p.stat().st_mtime if p.exists() else None,
                    "entries": sum(1 for _ in open(p)) if p.exists() else 0})
    return res


async def update_geoip(force: bool = False) -> str:
    """CrowdSec levert een GeoLite2-database mee; zonder die database halen we DB-IP Lite (CC BY 4.0) op."""
    if CROWDSEC_GEO.exists():
        return "GeoLite2 van CrowdSec in gebruik"
    p = SEC_DIR / "geoip" / "dbip-country-lite.mmdb"
    if not force and p.exists() and time.time() - p.stat().st_mtime < 25 * 86400:
        return "DB-IP Lite actueel"
    today = date.today()
    months = [today.strftime("%Y-%m"), (today.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")]
    async with httpx.AsyncClient(timeout=120, follow_redirects=True) as c:
        for m in months:
            try:
                r = await c.get(f"https://download.db-ip.com/free/dbip-country-lite-{m}.mmdb.gz")
                if r.status_code != 200:
                    continue
                data = gzip.decompress(r.content)
            except (httpx.HTTPError, OSError):
                continue
            tmp = p.with_suffix(".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, p)
            db.log("info", "beveiliging", f"Landendatabase bijgewerkt (DB-IP Lite {m})")
            return f"DB-IP Lite {m} gedownload"
    db.log("error", "beveiliging", "Landendatabase downloaden mislukt")
    return "Downloaden van de landendatabase mislukt"


def rotate_access_log() -> None:
    """Traefik schrijft met O_APPEND, CrowdSec volgt het bestand: inkorten is veilig."""
    try:
        if ACCESS_LOG.exists() and ACCESS_LOG.stat().st_size > ACCESS_LOG_MAX:
            with open(ACCESS_LOG, "r+b") as f:
                f.truncate(0)
    except OSError:
        pass


# ---------------- gate ----------------
async def gate_status() -> dict:
    try:
        async with httpx.AsyncClient(timeout=3, trust_env=False) as c:
            r = await c.get(f"{GATE_URL}/status")
        r.raise_for_status()
        return {"up": True, **r.json()}
    except Exception as e:  # noqa: BLE001
        return {"up": False, "error": f"{type(e).__name__}: {e}"[:200]}


async def gate_lookup(ip: str) -> dict:
    async with httpx.AsyncClient(timeout=3, trust_env=False) as c:
        r = await c.get(f"{GATE_URL}/lookup", params={"ip": ip})
    if r.status_code >= 400:
        raise SecError(r.json().get("error", "Opzoeken mislukt"))
    return r.json()


def recent_blocks(limit: int = 200) -> list[dict]:
    out = []
    for name in ("blocks.jsonl.1", "blocks.jsonl"):
        p = SEC_DIR / name
        if not p.exists():
            continue
        with open(p, "rb") as f:
            size = f.seek(0, 2)
            f.seek(max(0, size - 512 * 1024))
            data = f.read()
        for line in data.splitlines()[-2000:]:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    out.sort(key=lambda e: e.get("time", 0), reverse=True)
    return out[:limit]


# ---------------- CrowdSec (machine-API) ----------------
class CrowdSec:
    def __init__(self):
        self._jwt, self._exp = None, 0.0

    def _creds(self) -> dict | None:
        p = SEC_DIR / "crowdsec-machine.json"
        if p.exists():
            return json.loads(p.read_text())
        return None

    async def _register(self) -> dict:
        if not REG_TOKEN:
            raise SecError("CROWDSEC_REG_TOKEN ontbreekt in .env (draai de update via de installer)")
        creds = {"machine_id": f"homelab-dashboard-{secrets.token_hex(3)}", "password": secrets.token_urlsafe(24)}
        async with httpx.AsyncClient(timeout=10, trust_env=False) as c:
            r = await c.post(f"{LAPI}/v1/watchers", json={**creds, "registration_token": REG_TOKEN})
        if r.status_code not in (201, 202):
            raise SecError(f"Aanmelden bij CrowdSec mislukt ({r.status_code}): {r.text[:150]}")
        p = SEC_DIR / "crowdsec-machine.json"
        p.write_text(json.dumps(creds))
        os.chmod(p, 0o600)
        db.log("info", "beveiliging", f"Dashboard aangemeld bij CrowdSec als {creds['machine_id']}")
        return creds

    async def _token(self) -> str:
        if self._jwt and time.time() < self._exp - 60:
            return self._jwt
        creds = self._creds() or await self._register()
        async with httpx.AsyncClient(timeout=10, trust_env=False) as c:
            r = await c.post(f"{LAPI}/v1/watchers/login", json=creds)
            if r.status_code in (401, 403):
                (SEC_DIR / "crowdsec-machine.json").unlink(missing_ok=True)
                creds = await self._register()
                r = await c.post(f"{LAPI}/v1/watchers/login", json=creds)
        if r.status_code != 200:
            raise SecError(f"Inloggen bij CrowdSec mislukt ({r.status_code})")
        self._jwt, self._exp = r.json()["token"], time.time() + 50 * 60
        return self._jwt

    async def _req(self, method: str, path: str, **kw):
        tok = await self._token()
        async with httpx.AsyncClient(timeout=15, trust_env=False) as c:
            r = await c.request(method, f"{LAPI}{path}", headers={"Authorization": f"Bearer {tok}"}, **kw)
        if r.status_code == 401:
            self._jwt = None
            tok = await self._token()
            async with httpx.AsyncClient(timeout=15, trust_env=False) as c:
                r = await c.request(method, f"{LAPI}{path}", headers={"Authorization": f"Bearer {tok}"}, **kw)
        if r.status_code >= 400:
            raise SecError(f"CrowdSec {method} {path.split('?')[0]} → {r.status_code}: {r.text[:150]}")
        return r.json() if r.content else None

    async def health(self) -> dict:
        try:
            async with httpx.AsyncClient(timeout=3, trust_env=False) as c:
                r = await c.get(f"{LAPI}/health")
            return {"up": r.status_code == 200}
        except httpx.HTTPError as e:
            return {"up": False, "error": f"{type(e).__name__}"}

    async def local_alerts(self, hours: int = 72, limit: int = 100) -> list[dict]:
        """Detecties door je eigen CrowdSec (niet de community-lijst), met de blokkade die eruit volgde."""
        data = await self._req("GET", "/v1/alerts", params={"since": f"{hours}h", "limit": limit,
                                                             "include_capi": "false", "origin": "crowdsec"}) or []
        out = []
        for a in data:
            src = a.get("source") or {}
            # opgeheven/verlopen blokkades houden een negatieve resterende duur: die tellen niet meer
            decs = [d for d in (a.get("decisions") or []) if not str(d.get("duration") or "").startswith("-")]
            out.append({
                "id": a.get("id"), "time": a.get("created_at") or a.get("start_at"),
                "scenario": a.get("scenario"), "ip": src.get("ip") or src.get("value"),
                "country": src.get("cn"), "as": src.get("as_name"), "events": a.get("events_count"),
                "decisions": [{"id": d.get("id"), "type": d.get("type"), "duration": d.get("duration"),
                               "value": d.get("value"), "until": d.get("until")} for d in decs],
            })
        return out

    async def unban(self, ip: str) -> int:
        ipaddress.ip_address(ip)
        data = await self._req("DELETE", "/v1/decisions", params={"ip": ip}) or {}
        n = int(data.get("nbDeleted", 0) or 0)
        db.log("warn", "beveiliging", f"CrowdSec-blokkade opgeheven voor {ip} ({n})")
        return n


crowdsec = CrowdSec()
