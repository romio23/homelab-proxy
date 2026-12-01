"""Webpoorten op een container/VM vinden: TCP-scan + HTTP(S)-probe."""
import asyncio
import ipaddress
import re

import httpx

from . import config

# Veelgebruikte poorten van homelab-apps (Proxmox community-scripts, *arr, media, dashboards, ...)
COMMON_PORTS = [
    80, 81, 443, 1880, 2283, 2342, 3000, 3001, 3002, 3579, 4533, 5000, 5001, 5055, 5076, 5232, 5600, 5678,
    5800, 6060, 6767, 6875, 7474, 7575, 7878, 8000, 8001, 8008, 8010, 8020, 8042, 8065, 8080, 8081, 8082,
    8083, 8084, 8085, 8086, 8088, 8089, 8090, 8091, 8096, 8112, 8123, 8180, 8181, 8200, 8222, 8265, 8384,
    8443, 8480, 8501, 8686, 8787, 8800, 8880, 8888, 8920, 8971, 8989, 9000, 9001, 9080, 9090, 9091, 9117,
    9443, 9696, 9925, 10000, 11000, 13378, 19999, 32400,
]

TAG_RE = re.compile(r"^(https?|port)[-_:]?(\d{1,5})$", re.I)
TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)


def tag_hints(tags: list[str]) -> list[dict]:
    """Proxmox-tags als 'port-8000', 'http-8000' of 'https-8443' gaan voor."""
    out = []
    for t in tags or []:
        m = TAG_RE.match(t.strip())
        if m and 1 <= int(m.group(2)) <= 65535:
            kind = m.group(1).lower()
            out.append({"port": int(m.group(2)), "scheme": "https" if kind == "https" else None})
    return out


def _allowed(host: str) -> bool:
    try:
        a = ipaddress.ip_address(host)
    except ValueError:
        return False
    return a.is_private and not a.is_loopback


async def _is_open(host: str, port: int, timeout: float = 0.8) -> bool:
    try:
        _r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        w.close()
        try:
            await w.wait_closed()
        except Exception:  # noqa: BLE001
            pass
        return True
    except Exception:  # noqa: BLE001
        return False


async def _probe(host: str, port: int) -> dict:
    """Eerst https proberen (een plain-http-server breekt de TLS-handshake direct af), dan http."""
    res = {"port": port, "scheme": None, "status": None, "title": None, "server": None}
    for scheme in ("https", "http"):
        try:
            async with httpx.AsyncClient(verify=False, timeout=3, follow_redirects=False, trust_env=False) as c:
                async with c.stream("GET", f"{scheme}://{host}:{port}/") as r:
                    body = b""
                    async for chunk in r.aiter_bytes():
                        body += chunk
                        if len(body) > 65536:
                            break
            res.update(scheme=scheme, status=r.status_code, server=r.headers.get("server"))
            m = TITLE_RE.search(body)
            if m:
                res["title"] = re.sub(r"\s+", " ", m.group(1).decode("utf-8", "replace")).strip()[:80] or None
            return res
        except (httpx.HTTPError, ValueError):
            continue
    return res


async def scan(host: str, extra: list[int] | None = None) -> list[dict]:
    if not _allowed(host):
        raise ValueError("Alleen privé-IP-adressen (je eigen netwerk) kunnen gescand worden")
    ports = sorted(set(COMMON_PORTS + [p for p in (extra or []) if 1 <= p <= 65535]))
    sem = asyncio.Semaphore(64)

    async def check(p):
        async with sem:
            return p if await _is_open(host, p) else None

    open_ports = [p for p in await asyncio.gather(*(check(p) for p in ports)) if p]
    results = await asyncio.gather(*(_probe(host, p) for p in open_ports))
    for r in results:
        r["sensitive"] = config.SENSITIVE_PORTS.get(r["port"])
        r["web"] = r["scheme"] is not None
    # webpoorten eerst, gevoelige poorten achteraan
    results.sort(key=lambda r: (not r["web"], bool(r["sensitive"]), r["port"]))
    return results
