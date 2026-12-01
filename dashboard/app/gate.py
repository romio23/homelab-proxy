"""Gate: controleert elk verzoek (Traefik forwardAuth) tegen CrowdSec, blacklists, eigen lijsten en landen.

Draait als aparte container, zodat een herstart van het dashboard je sites niet raakt.
Bij twijfel (geen configuratie, interne fout) laat de gate verkeer door: liever bereikbaar dan alles dicht.
"""
import asyncio
import ipaddress
import json
import os
import time
from collections import Counter, deque
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from .ipset import IPSet

SEC_DIR = Path(os.environ.get("SECURITY_DIR", "./data/security"))
LAPI = os.environ.get("CROWDSEC_LAPI", "http://crowdsec:8080").rstrip("/")
BOUNCER_KEY = os.environ.get("CROWDSEC_BOUNCER_KEY", "")
GEOIP_PATHS = [p for p in os.environ.get(
    "GEOIP_PATHS", "/crowdsec-data/GeoLite2-City.mmdb:/data/security/geoip/dbip-country-lite.mmdb").split(":") if p]
POLL = int(os.environ.get("CROWDSEC_POLL", "10"))
DOCKER_NET = ipaddress.ip_network(os.environ.get("DOCKER_SUBNET", "172.30.0.0/24"), strict=False)
BLOCK_LOG_MAX = 2 * 1024 * 1024

S = {
    "cfg": {}, "cfg_mtime": 0.0,
    "trusted_proxies": IPSet(), "lan": IPSet(), "allow": IPSet(), "deny": IPSet(),
    "lists": {}, "lists_mtime": {},
    "cs_ips": {}, "cs_ranges": {}, "cs_rangeset": IPSet(), "cs_synced": None, "cs_error": None,
    "geo": None, "geo_path": None, "geo_mtime": 0.0,
    "counts": Counter(), "recent": deque(maxlen=200), "started": time.time(),
}


# ---------------- configuratie & bestanden ----------------
def _load_cfg():
    p = SEC_DIR / "config.json"
    try:
        m = p.stat().st_mtime
    except OSError:
        S["cfg"] = {}
        return
    if m == S["cfg_mtime"]:
        return
    try:
        c = json.loads(p.read_text())
    except (OSError, ValueError):
        return
    S["cfg"], S["cfg_mtime"] = c, m
    S["trusted_proxies"] = IPSet(c.get("trusted_proxies", []))
    S["lan"] = IPSet(c.get("trusted_lan", []) + ["127.0.0.0/8", "::1/128"])
    S["allow"] = IPSet(c.get("allow", []))
    S["deny"] = IPSet(c.get("deny", []))


def _load_lists():
    wanted = set(S["cfg"].get("lists", []))
    for name in list(S["lists"]):
        if name not in wanted:
            S["lists"].pop(name)
            S["lists_mtime"].pop(name, None)
    for name in wanted:
        p = SEC_DIR / "lists" / f"{name}.txt"
        try:
            m = p.stat().st_mtime
        except OSError:
            continue
        if S["lists_mtime"].get(name) == m:
            continue
        S["lists"][name] = IPSet(p.read_text().split())
        S["lists_mtime"][name] = m


def _load_geo():
    for path in GEOIP_PATHS:
        p = Path(path)
        try:
            m = p.stat().st_mtime
        except OSError:
            continue
        if S["geo_path"] == path and S["geo_mtime"] == m:
            return
        try:
            import maxminddb
            S["geo"] = maxminddb.open_database(str(p))
            S["geo_path"], S["geo_mtime"] = path, m
        except Exception:  # noqa: BLE001
            continue
        return


def country(ip) -> str | None:
    db = S["geo"]
    if not db:
        return None
    try:
        r = db.get(str(ip)) or {}
    except (ValueError, TypeError):
        return None
    c = r.get("country") or r.get("registered_country") or {}
    return c.get("iso_code")


# ---------------- CrowdSec ----------------
async def _crowdsec_loop():
    startup = True
    while True:
        if not BOUNCER_KEY or not S["cfg"].get("crowdsec", True):
            await asyncio.sleep(POLL)
            continue
        try:
            async with httpx.AsyncClient(timeout=30, trust_env=False) as c:
                r = await c.get(f"{LAPI}/v1/decisions/stream", params={"startup": str(startup).lower()},
                                headers={"X-Api-Key": BOUNCER_KEY})
            r.raise_for_status()
            data = r.json() or {}
            ranges_changed = False
            for d in data.get("deleted") or []:
                scope, val = (d.get("scope") or "").lower(), d.get("value")
                if scope == "ip":
                    S["cs_ips"].pop(_norm(val), None)
                elif scope == "range":
                    ranges_changed |= S["cs_ranges"].pop(val, None) is not None
            for d in data.get("new") or []:
                scope, val = (d.get("scope") or "").lower(), d.get("value")
                if d.get("type", "ban") not in ("ban", "captcha"):
                    continue
                info = {"origin": d.get("origin"), "scenario": d.get("scenario"), "until": d.get("duration")}
                if scope == "ip":
                    S["cs_ips"][_norm(val)] = info
                elif scope == "range":
                    S["cs_ranges"][val] = info
                    ranges_changed = True
            if ranges_changed or startup:
                S["cs_rangeset"] = IPSet(list(S["cs_ranges"]))
            S["cs_synced"], S["cs_error"], startup = time.time(), None, False
        except Exception as e:  # noqa: BLE001
            S["cs_error"] = f"{type(e).__name__}: {e}"[:300]
            startup = True          # bij een fout volledig opnieuw ophalen
        await asyncio.sleep(POLL)


def _norm(v):
    try:
        a = ipaddress.ip_address(v)
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        return str(a)
    except (ValueError, TypeError):
        return v


async def _files_loop():
    while True:
        try:
            _load_cfg()
            _load_lists()
            _load_geo()
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(5)


@asynccontextmanager
async def lifespan(_app):
    _load_cfg()
    _load_lists()
    _load_geo()
    tasks = [asyncio.create_task(_files_loop()), asyncio.create_task(_crowdsec_loop())]
    yield
    for t in tasks:
        t.cancel()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


# ---------------- beslissen ----------------
def client_ip(request: Request):
    """Echte bezoeker: van rechts door X-Forwarded-For lopen en vertrouwde proxies overslaan.
    Traefik gooit X-Forwarded-For van onvertrouwde bronnen al weg, dus dit is niet te vervalsen."""
    chain = [p.strip() for p in (request.headers.get("x-forwarded-for") or "").split(",") if p.strip()]
    if not chain and request.client:
        chain = [request.client.host]
    tp = S["trusted_proxies"]
    for hop in reversed(chain):
        try:
            a = ipaddress.ip_address(hop)
        except ValueError:
            continue
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        if a in tp:
            continue
        return a
    try:
        return ipaddress.ip_address(chain[0]) if chain else None
    except ValueError:
        return None


def decide(ip) -> tuple[str, str] | None:
    """None = toestaan; anders (categorie, reden)."""
    cfg = S["cfg"]
    if ip is None or not cfg.get("enabled"):
        return None
    if ip in S["lan"] or not ip.is_global:
        return None
    if ip in S["allow"]:
        return None
    if ip in S["deny"]:
        return ("eigen lijst", "handmatig geblokkeerd")
    s = str(ip)
    if cfg.get("crowdsec", True):
        hit = S["cs_ips"].get(s)
        if hit is None and ip in S["cs_rangeset"]:
            hit = {"origin": "crowdsec", "scenario": "IP-reeks"}
        if hit:
            origin = (hit.get("origin") or "").lower()
            cat = "community-blacklist" if origin in ("capi", "lists") else "CrowdSec"
            return (cat, hit.get("scenario") or origin or "CrowdSec")
    for name, ips in S["lists"].items():
        if ip in ips:
            return ("blacklist", name)
    mode = cfg.get("country_mode", "off")
    if mode in ("block", "allow"):
        cc = country(ip)
        listed = set(cfg.get("countries", []))
        if cc is None:
            if mode == "allow" and not cfg.get("allow_unknown_country", True):
                return ("land", "onbekend land")
        elif mode == "block" and cc in listed:
            return ("land", cc)
        elif mode == "allow" and cc not in listed:
            return ("land", cc)
    return None


BLOCK_PAGE = """<!doctype html><html lang="nl"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Toegang geweigerd</title><body style="font-family:system-ui,sans-serif;background:#1f1f1f;color:#ddd;display:grid;place-items:center;height:100vh;margin:0">
<div style="text-align:center;max-width:420px;padding:20px"><div style="font-size:48px">⛔</div><h1 style="font-weight:500">Toegang geweigerd</h1>
<p>Je verzoek is door de beveiliging geblokkeerd.<br>Access denied.</p><p style="color:#888;font-size:12px">Referentie: {ref}</p></div></body></html>"""


def _log_block(ip, cat, reason, request: Request):
    host = request.headers.get("x-forwarded-host", "")
    path = request.headers.get("x-forwarded-uri", "")
    ev = {"time": time.time(), "ip": str(ip), "category": cat, "reason": reason, "host": host,
          "path": path[:200], "country": country(ip)}
    S["recent"].append(ev)
    S["counts"][cat] += 1
    p = SEC_DIR / "blocks.jsonl"
    try:
        if p.exists() and p.stat().st_size > BLOCK_LOG_MAX:
            p.replace(SEC_DIR / "blocks.jsonl.1")
        with open(p, "a") as f:
            f.write(json.dumps(ev) + "\n")
    except OSError:
        pass


@app.get("/check")
async def check(request: Request):
    try:
        ip = client_ip(request)
        verdict = decide(ip)
    except Exception:  # noqa: BLE001  — bij een interne fout niet alles dichtzetten
        return PlainTextResponse("ok")
    if ip is not None and ip in DOCKER_NET:
        S["counts"]["docker-ip"] += 1        # zie status: Docker verbergt dan het echte bezoekers-IP
    if not verdict:
        S["counts"]["toegestaan"] += 1
        return PlainTextResponse("ok")
    _log_block(ip, *verdict, request)
    ref = f"{int(time.time()):x}"
    return HTMLResponse(BLOCK_PAGE.format(ref=ref), status_code=403)


@app.get("/status")
async def status():
    origins = Counter((v.get("origin") or "?").lower() for v in S["cs_ips"].values())
    return JSONResponse({
        "enabled": bool(S["cfg"].get("enabled")),
        "config_loaded": bool(S["cfg"]),
        "crowdsec": {"synced": S["cs_synced"], "error": S["cs_error"], "ips": len(S["cs_ips"]),
                     "ranges": len(S["cs_ranges"]), "by_origin": dict(origins), "key_set": bool(BOUNCER_KEY)},
        "lists": {k: len(v) for k, v in S["lists"].items()},
        "geo": {"path": S["geo_path"], "loaded": S["geo"] is not None},
        "counts": dict(S["counts"]), "uptime": time.time() - S["started"],
    })


@app.get("/lookup")
async def lookup(ip: str):
    """Voor het dashboard: waarom zou dit IP geblokkeerd worden?"""
    try:
        a = ipaddress.ip_address(ip.strip())
    except ValueError:
        return JSONResponse({"error": "ongeldig IP"}, status_code=400)
    v = decide(a)
    return {"ip": str(a), "country": country(a), "blocked": bool(v),
            "category": v[0] if v else None, "reason": v[1] if v else None,
            "lan": a in S["lan"], "allowlisted": a in S["allow"]}


@app.get("/healthz")
async def healthz():
    return {"ok": True}
