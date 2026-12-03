"""Staat er een nieuwere versie van de containers (Traefik, Authelia, CrowdSec, cloudflared)? Alleen kijken en melden.

Het dashboard heeft geen Docker-toegang. Het hulpscript in de LXC (scripts/self-update.sh, actie 'images') schrijft daarom
de digests van de lokale images naar data/image-status.json. Hier vragen we aan het register welke digest de tag nu heeft
(een HEAD-verzoek op de manifest, geen pull) en vergelijken die. Gelijk = bijgewerkt, anders staat er een nieuwere image.
Alleen bekende openbare registers; alles wat daar niet bij hoort (zoals het zelf gebouwde dashboard) wordt overgeslagen.
Bijwerken doe je zelf, met de knop 'Containers bijwerken' of `bash scripts/update.sh`."""
import asyncio
import json
import re
import time
from urllib.parse import parse_qsl, urlparse

import httpx

from . import config, db, updater

LOCAL = config.DATA_DIR / "image-status.json"
MAX_AGE = 20 * 3600                  # zo oud mag de lokale lijst zijn voor we hem opnieuw laten maken
WAIT_LOCAL = 40                      # seconden wachten op het hulpscript
MAX_IMAGES = 20
# register in de naam van de image -> (host van de API, hosts waar een token mag worden gehaald)
REGISTRIES = {
    "docker.io": ("registry-1.docker.io", {"auth.docker.io"}),
    "ghcr.io": ("ghcr.io", {"ghcr.io"}),
    "quay.io": ("quay.io", {"quay.io"}),
    "gcr.io": ("gcr.io", {"gcr.io"}),
    "mcr.microsoft.com": ("mcr.microsoft.com", set()),
}
ACCEPT = ", ".join(["application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
                    "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"])
IMG_RE = re.compile(r"^[a-z0-9][a-z0-9._:/-]{0,199}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
state = {"rows": [], "checked": None, "local_updated": None, "error": None}
_lock = asyncio.Lock()


def parse_ref(image: str):
    """'traefik:v3.5' -> ('docker.io', 'library/traefik', 'v3.5'). None als het geen tag-verwijzing is."""
    image = (image or "").strip().lower()
    if not IMG_RE.match(image) or "@" in image:
        return None
    parts = image.split("/")
    reg = "docker.io"
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        reg = parts.pop(0)
    path = "/".join(parts)
    tag = "latest"
    if ":" in path.split("/")[-1]:
        path, tag = path.rsplit(":", 1)
    if not path or not re.match(r"^[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*$", path) \
            or not re.match(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$", tag):
        return None
    if reg == "docker.io" and "/" not in path:
        path = "library/" + path
    return reg, path, tag


def read_local() -> dict | None:
    try:
        d = json.loads(LOCAL.read_text())
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) and isinstance(d.get("images"), list) else None


async def _token(realm_hosts: set, www: str, client: httpx.AsyncClient):
    m = dict(re.findall(r'(\w+)="([^"]*)"', www or ""))
    realm = m.get("realm")
    if not realm:
        return None
    u = urlparse(realm)
    if u.scheme != "https" or u.hostname not in realm_hosts:        # nooit een token halen bij een onbekende host
        return None
    q = dict(parse_qsl(u.query))
    for k in ("service", "scope"):
        if m.get(k):
            q[k] = m[k]
    r = await client.get(f"{u.scheme}://{u.netloc}{u.path}", params=q, follow_redirects=False)
    if r.status_code != 200:
        return None
    j = r.json() or {}
    return j.get("token") or j.get("access_token")


async def registry_digest(reg: str, path: str, tag: str):
    host, realm_hosts = REGISTRIES[reg]
    url = f"https://{host}/v2/{path}/manifests/{tag}"
    h = {"Accept": ACCEPT, "User-Agent": "homelab-proxy"}
    try:
        async with httpx.AsyncClient(timeout=10, trust_env=False, follow_redirects=False) as c:
            r = await c.head(url, headers=h)
            if r.status_code == 401:
                tok = await _token(realm_hosts, r.headers.get("WWW-Authenticate"), c)
                if not tok:
                    return None
                r = await c.head(url, headers={**h, "Authorization": "Bearer " + tok})
        d = r.headers.get("Docker-Content-Digest") if r.status_code == 200 else None
        return d if d and DIGEST_RE.match(d) else None
    except (httpx.HTTPError, ValueError):
        return None


async def describe(local: dict, fetch=None) -> list[dict]:
    fetch = fetch or registry_digest
    rows = []
    for item in (local.get("images") or [])[:MAX_IMAGES]:
        image = str(item.get("image") or "")
        digests = [d for d in (item.get("digests") or []) if isinstance(d, str) and DIGEST_RE.match(d)]
        row = {"image": image[:120], "installed": None, "latest": None, "update": None, "note": None}
        rows.append(row)
        ref = parse_ref(image)
        if not ref or ref[0] not in REGISTRIES or image.startswith("homelab-proxy-"):   # compose bouwt dashboard en gate zelf
            row["note"] = "zelf gebouwd of eigen register: niet gecontroleerd"
            continue
        if not digests:
            row["note"] = "nog niet opgehaald via een register"
            continue
        row["installed"] = digests[0][7:19]
        latest = await fetch(*ref)
        if not latest:
            row["note"] = "register gaf geen antwoord"
            continue
        row["latest"] = latest[7:19]
        row["update"] = latest not in digests
    rows.sort(key=lambda r: (not r["update"], r["image"]))
    return rows


async def refresh(force: bool = False, fetch=None, wait: int = WAIT_LOCAL) -> dict:
    """Lokale lijst (zo nodig opnieuw laten maken) vergelijken met de registers."""
    async with _lock:
        local = read_local()
        stale = not local or time.time() - float(local.get("updated") or 0) > MAX_AGE
        if force or stale:
            before = (local or {}).get("updated")
            try:
                updater.request("images")
            except updater.UpdateError as e:
                state["error"] = str(e) if not local else None       # er is nog een oude lijst: die gebruiken we
            else:
                for _ in range(max(1, wait * 2)):
                    await asyncio.sleep(0.5)
                    new = read_local()
                    if new and new.get("updated") != before:
                        local = new
                        break
                else:
                    state["error"] = "Het hulpscript antwoordde niet op tijd (is de update-helper actief?)"
        if not local:
            state["checked"] = time.time()
            return info()
        state["rows"] = await describe(local, fetch)
        state["local_updated"] = local.get("updated")
        state["checked"] = time.time()
        silent = [r for r in state["rows"] if r["note"] == "register gaf geen antwoord"]
        state["error"] = ("De registers gaven geen antwoord (geen internet?)"
                          if silent and not any(r["latest"] for r in state["rows"]) else None)
        return info()


async def ensure() -> dict:
    """Voor de pagina: de uitkomst in het geheugen is weg na een herstart van het dashboard, of ouder dan de lijst die
    het hulpscript na een update schreef. Dan opnieuw vergelijken (zonder het hulpscript te vragen)."""
    local = read_local()
    if local and (not state["checked"] or local.get("updated") != state["local_updated"]):
        return await refresh(wait=0)
    return info()


def info() -> dict:
    rows = state["rows"]
    return {"images": rows, "updates": [r["image"] for r in rows if r.get("update")],
            "checked": state["checked"], "local_updated": state["local_updated"], "error": state["error"],
            "helper": updater.HELPER_ALIVE.exists(), "status": updater.status()}
