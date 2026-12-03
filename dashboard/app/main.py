"""Homelab Proxy dashboard — API + statische UI."""
import asyncio
import hmac
import ipaddress
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path

import bcrypt
import httpx
from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware

from . import (activity, authelia, backup, blockstats, certs, config, db, history, hosttest, images, notify, oidc, proxmox, scan, security,
               sessions, traefik_cfg, updater, worker)
from .version import __version__
from .cloudflare import CFError, client as cf
from .transip import TransIPError, client as transip

STATIC = Path(__file__).parent / "static"
_NETS = [ipaddress.ip_network(n, strict=False) for n in
         [n for n in config.ALLOWED_NETS if n.startswith("127.") or n == "::1/128"]
         + config.without_docker([n for n in config.ALLOWED_NETS if not (n.startswith("127.") or n == "::1/128")])]
SUB_RE = re.compile(r"^(@|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*)$")
DOMAIN_RE = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
HOST_RE = re.compile(r"^[a-zA-Z0-9.\-]{1,253}$")


@asynccontextmanager
async def lifespan(_app):
    try:
        authelia.ensure_portals()
    except authelia.MFAError as e:
        db.log("error", "mfa", str(e))
    traefik_cfg.write()
    authelia.write()
    if not config.ADMIN_PASSWORD:
        db.log("warn", "auth", "ADMIN_PASSWORD is leeg — inloggen is uitgeschakeld tot je hem instelt")
    db.log("info", "system", "Dashboard gestart")
    tasks = worker.start()
    yield
    for t in tasks:
        t.cancel()


app = FastAPI(title="Homelab Proxy", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None)


# ---------------- beveiliging ----------------
@app.middleware("http")
async def guard(request: Request, call_next):
    ip = request.client.host if request.client else ""
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        allowed = any(addr in n for n in _NETS)
    except ValueError:
        allowed = False
    if not allowed:
        return PlainTextResponse("Alleen bereikbaar vanaf het lokale netwerk", status_code=403)

    path = request.url.path
    if path.startswith("/api/") and path not in ("/api/login", "/api/me"):
        if not (request.session.get("user") and sessions.valid(request.session.get("sid"))):
            return JSONResponse({"detail": "Niet ingelogd"}, status_code=401)
    resp = await call_next(request)
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


app.add_middleware(SessionMiddleware, secret_key=config.secret_key(), session_cookie="hp_session",
                   max_age=60 * 60 * 12, same_site="strict", https_only=False)


class LoginIn(BaseModel):
    username: str
    password: str


@app.get("/healthz")
async def healthz():
    return {"ok": True}


@app.post("/api/login")
async def login(body: LoginIn, request: Request):
    if not config.ADMIN_PASSWORD:
        raise HTTPException(503, "ADMIN_PASSWORD is niet ingesteld in .env")
    ip = request.client.host if request.client else "?"
    wait = sessions.begin_attempt(ip)          # telt de poging meteen mee, ook bij gelijktijdige pogingen
    if wait:
        db.log("warn", "auth", f"Login geblokkeerd (te veel pogingen) vanaf {ip}")
        raise HTTPException(429, f"Te veel inlogpogingen. Probeer het over {int(wait // 60) + 1} minuten opnieuw.",
                            headers={"Retry-After": str(int(wait) + 1)})
    ok_user = hmac.compare_digest(body.username.encode(), config.ADMIN_USER.encode())
    ok_pw = hmac.compare_digest(body.password.encode(), config.ADMIN_PASSWORD.encode())
    if not (ok_user and ok_pw):
        db.log("warn", "auth", f"Mislukte login voor '{body.username[:64]}' vanaf {ip}")
        await asyncio.sleep(1)
        raise HTTPException(401, "Onjuiste gebruikersnaam of wachtwoord")
    sessions.succeeded(ip)
    request.session.clear()
    request.session["user"] = body.username
    request.session["sid"] = sessions.create()
    db.log("info", "auth", f"{body.username} ingelogd vanaf {ip}")
    return {"user": body.username}


@app.post("/api/logout")
async def logout(request: Request):
    sessions.revoke(request.session.get("sid"))      # ook een gekopieerde cookie werkt daarna niet meer
    request.session.clear()
    return {"ok": True}


@app.get("/api/me")
async def me(request: Request):
    ok = request.session.get("user") and sessions.valid(request.session.get("sid"))
    return {"user": request.session.get("user") if ok else None}


# ---------------- overzicht ----------------
def _hosts_full() -> list[dict]:
    cert_list = certs.list_certs()["certs"]
    up24 = history.uptime_all(24)
    rows = db.query(
        "SELECT h.*, d.name AS domain, d.wildcard, d.dns_provider FROM hosts h JOIN domains d ON d.id=h.domain_id "
        "ORDER BY d.name, h.subdomain")
    for h in rows:
        h["fqdn"] = traefik_cfg.fqdn(h["subdomain"], h["domain"])
        h["target"] = f"{h['target_scheme']}://{h['target_host']}:{h['target_port']}"
        h["health"] = worker.state["health"].get(h["id"])
        h["uptime24"] = up24.get(h["id"])
        c = certs.covers(cert_list, h["fqdn"])
        h["cert"] = {"main": c["main"], "days_left": c.get("days_left"), "staging": c.get("staging")} if c else None
        h["has_auth"] = bool(h.pop("auth_hash", None))
    return rows


@app.get("/api/overview")
async def overview():
    hosts = _hosts_full()
    cert_info = certs.list_certs()
    expiring = [c for c in cert_info["certs"] if (c.get("days_left") or 99) < 20]
    return {
        "version": __version__,
        "hosts": hosts,
        "counts": {
            "hosts": len(hosts),
            "enabled": sum(1 for h in hosts if h["enabled"]),
            "up": sum(1 for h in hosts if h["enabled"] and (h["health"] or {}).get("up")),
            "domains": len(db.query("SELECT id FROM domains")),
            "certs": len(cert_info["certs"]),
            "expiring": len(expiring),
        },
        "public_ip": worker.state["public_ip"] or db.get_setting("last_public_ip"),
        "traefik_up": worker.state["traefik_up"],
        "transip": {"configured": transip.configured, "read_only": config.TRANSIP_READ_ONLY,
                    "needed": bool(db.query("SELECT id FROM domains WHERE dns_provider='transip' LIMIT 1"))},
        "cloudflare": {"configured": cf.configured, "tunnel": bool(cf.tunnel),
                       "needed": bool(db.query("SELECT id FROM domains WHERE dns_provider='cloudflare' LIMIT 1"))},
        "dns_last_run": worker.state["dns_last_run"],
        "dns_last_result": worker.state["dns_last_result"],
    }


# ---------------- hosts ----------------
class HostIn(BaseModel):
    subdomain: str
    domain_id: int
    target_scheme: str = Field("http", pattern="^(http|https)$")
    target_host: str
    target_port: int = Field(..., ge=1, le=65535)
    pve_cluster: int | None = None
    pve_node: str | None = None
    pve_type: str | None = None
    pve_vmid: int | None = None
    pve_name: str | None = None
    follow_ip: bool = True
    enabled: bool = True
    manage_dns: bool = True
    auth_user: str | None = None
    auth_password: str | None = None     # leeg = ongewijzigd laten
    remove_auth: bool = False
    ip_allow: str | None = None
    notes: str | None = None
    expose: str = Field("direct", pattern="^(direct|cf_proxy|cf_tunnel)$")
    cf_access: bool = False
    mfa: bool = False
    mfa_bypass: str | None = None
    shield: bool = True
    force: bool = False                  # waarschuwing over gevoelige poort negeren


PATH_RE = re.compile(r"^/[A-Za-z0-9/_.~-]{0,200}$")


def _validate_mfa(b: HostIn, dom: dict, host_id: int | None):
    if b.mfa_bypass:
        paths = [p.strip() for p in b.mfa_bypass.split(",") if p.strip()]
        for p in paths:
            if not PATH_RE.match(p) or p == "/":
                raise HTTPException(400, f"Ongeldig pad zonder MFA: {p} (moet beginnen met /, bijv. /api)")
        b.mfa_bypass = ",".join(paths) or None
    if not b.mfa:
        return
    if not authelia.active_users():
        raise HTTPException(400, "Maak eerst een gebruiker aan op de pagina MFA, anders kan niemand inloggen")
    sub = authelia.get("mfa_portal_sub")
    if b.subdomain == sub:
        raise HTTPException(400, f"'{sub}' is de naam van het MFA-inlogportaal; kies een andere hostnaam")
    portal = db.one("SELECT id FROM hosts WHERE domain_id=? AND system=?", (dom["id"], authelia.SYSTEM_PORTAL))
    clash = db.one("SELECT id FROM hosts WHERE domain_id=? AND subdomain=? AND (system IS NULL OR system='')",
                   (dom["id"], sub))
    if not portal and clash and clash["id"] != host_id:
        raise HTTPException(409, f"{sub}.{dom['name']} is al in gebruik. Het MFA-portaal heeft die naam nodig: "
                                 "kies een andere portaalnaam op de pagina MFA.")


def _validate_host(b: HostIn, host_id: int | None = None):
    b.subdomain = b.subdomain.strip().lower() or "@"
    if not SUB_RE.match(b.subdomain):
        raise HTTPException(400, "Ongeldig subdomein (alleen a-z, 0-9 en '-', of '@' voor het domein zelf)")
    dom = db.one("SELECT * FROM domains WHERE id=?", (b.domain_id,))
    if not dom:
        raise HTTPException(400, "Onbekend domein")
    if b.expose != "direct" and dom["dns_provider"] != "cloudflare":
        raise HTTPException(400, f"{dom['name']} gebruikt TransIP-DNS. Cloudflare-proxy en Tunnel werken alleen "
                                 "voor domeinen met DNS bij Cloudflare (Domeinen → Opties).")
    if b.expose == "cf_tunnel" and not cf.tunnel:
        raise HTTPException(400, "Geen Cloudflare Tunnel ingesteld: zet CF_TUNNEL_TOKEN in .env")
    if b.expose == "direct":
        b.cf_access = False
    if b.cf_access and not cf.tunnel:
        raise HTTPException(400, "Voor Cloudflare Access is CF_TUNNEL_TOKEN nodig (daaruit volgt je account-ID)")
    b.target_host = b.target_host.strip()
    if not HOST_RE.match(b.target_host):
        raise HTTPException(400, "Ongeldig doeladres")
    dup = db.one("SELECT id FROM hosts WHERE subdomain=? AND domain_id=?", (b.subdomain, b.domain_id))
    if dup and dup["id"] != host_id:
        raise HTTPException(409, "Deze hostnaam bestaat al")
    if b.ip_allow:
        parts = [p.strip() for p in b.ip_allow.split(",") if p.strip()]
        for p in parts:
            try:
                ipaddress.ip_network(p, strict=False)
            except ValueError:
                raise HTTPException(400, f"Ongeldig IP/CIDR in allowlist: {p}") from None
        b.ip_allow = ",".join(parts)
    if b.auth_user and not re.match(r"^[A-Za-z0-9._-]{1,64}$", b.auth_user):
        raise HTTPException(400, "Ongeldige gebruikersnaam voor basic-auth")
    _validate_mfa(b, dom, host_id)
    if not b.force and b.target_port in config.SENSITIVE_PORTS:
        raise HTTPException(428, f"Poort {b.target_port} is meestal {config.SENSITIVE_PORTS[b.target_port]}. "
                                 "Dit wil je normaal niet op internet zetten.")


def _auth_hash(pw: str) -> str:
    # Traefik accepteert bcrypt; $2y$-prefix voor maximale compatibiliteit
    if len(pw.encode()) > 72:      # bcrypt kan niet meer dan 72 bytes hashen (bcrypt 5 weigert het in plaats van af te kappen)
        raise HTTPException(400, "Het wachtwoord voor basic-auth mag maximaal 72 tekens (bytes) lang zijn")
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=10)).decode().replace("$2b$", "$2y$", 1)


async def _apply(reason: str):
    try:
        authelia.ensure_portals()
    except authelia.MFAError as e:
        db.log("error", "mfa", str(e))
    traefik_cfg.write()
    authelia.write()
    db.log("info", "traefik", f"Config bijgewerkt ({reason})")
    try:
        await worker.sync_dns()
    except Exception as e:  # noqa: BLE001
        db.log("error", "dns", str(e))


@app.get("/api/hosts")
async def list_hosts():
    return _hosts_full()


@app.post("/api/hosts")
async def create_host(b: HostIn):
    _validate_host(b)
    now = time.time()
    auth_hash = _auth_hash(b.auth_password) if b.auth_user and b.auth_password else None
    hid = db.execute(
        "INSERT INTO hosts(subdomain,domain_id,target_scheme,target_host,target_port,pve_cluster,pve_node,"
        "pve_type,pve_vmid,pve_name,follow_ip,enabled,manage_dns,auth_user,auth_hash,ip_allow,notes,expose,cf_access,"
        "mfa,mfa_bypass,shield,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (b.subdomain, b.domain_id, b.target_scheme, b.target_host, b.target_port, b.pve_cluster, b.pve_node,
         b.pve_type, b.pve_vmid, b.pve_name, int(b.follow_ip), int(b.enabled), int(b.manage_dns),
         b.auth_user if auth_hash else None, auth_hash, b.ip_allow or None, b.notes, b.expose, int(b.cf_access),
         int(b.mfa), b.mfa_bypass, int(b.shield), now, now))
    h = db.one("SELECT h.subdomain, d.name FROM hosts h JOIN domains d ON d.id=h.domain_id WHERE h.id=?", (hid,))
    db.log("info", "hosts", f"Gepubliceerd: {traefik_cfg.fqdn(h['subdomain'], h['name'])} → "
                            f"{b.target_scheme}://{b.target_host}:{b.target_port}")
    await _apply("host toegevoegd")
    return {"id": hid}


@app.put("/api/hosts/{hid}")
async def update_host(hid: int, b: HostIn):
    cur = db.one("SELECT * FROM hosts WHERE id=?", (hid,))
    if not cur:
        raise HTTPException(404, "Host niet gevonden")
    if cur.get("system"):
        # MFA-portaal: alleen de manier van bereikbaar maken is aan te passen
        dom = db.one("SELECT * FROM domains WHERE id=?", (cur["domain_id"],))
        if b.expose != "direct" and dom["dns_provider"] != "cloudflare":
            raise HTTPException(400, "Dit domein gebruikt TransIP-DNS: alleen Direct is mogelijk")
        if b.expose == "cf_tunnel" and not cf.tunnel:
            raise HTTPException(400, "Geen Cloudflare Tunnel ingesteld")
        db.execute("UPDATE hosts SET expose=?, ip_allow=?, updated=? WHERE id=?",
                   (b.expose, None, time.time(), hid))
        await _apply("MFA-portaal bijgewerkt")
        return {"ok": True}
    _validate_host(b, hid)
    auth_user, auth_hash = cur["auth_user"], cur["auth_hash"]
    if b.remove_auth or not b.auth_user:
        auth_user, auth_hash = None, None
    elif b.auth_password:
        auth_user, auth_hash = b.auth_user, _auth_hash(b.auth_password)
    elif auth_hash:
        auth_user = b.auth_user
    db.execute(
        "UPDATE hosts SET subdomain=?,domain_id=?,target_scheme=?,target_host=?,target_port=?,pve_cluster=?,"
        "pve_node=?,pve_type=?,pve_vmid=?,pve_name=?,follow_ip=?,enabled=?,manage_dns=?,auth_user=?,auth_hash=?,"
        "ip_allow=?,notes=?,expose=?,cf_access=?,mfa=?,mfa_bypass=?,shield=?,updated=? WHERE id=?",
        (b.subdomain, b.domain_id, b.target_scheme, b.target_host, b.target_port, b.pve_cluster, b.pve_node,
         b.pve_type, b.pve_vmid, b.pve_name, int(b.follow_ip), int(b.enabled), int(b.manage_dns),
         auth_user, auth_hash, b.ip_allow or None, b.notes, b.expose, int(b.cf_access), int(b.mfa), b.mfa_bypass,
         int(b.shield), time.time(), hid))
    db.log("info", "hosts", f"Host #{hid} bijgewerkt")
    await _apply("host bijgewerkt")
    return {"ok": True}


@app.get("/api/hosts/{hid}/history")
async def host_history(hid: int):
    if not db.one("SELECT id FROM hosts WHERE id=?", (hid,)):
        raise HTTPException(404, "Host niet gevonden")
    return history.detail(hid)


@app.post("/api/hosts/{hid}/toggle")
async def toggle_host(hid: int):
    cur = db.one("SELECT enabled, system FROM hosts WHERE id=?", (hid,))
    if not cur:
        raise HTTPException(404, "Host niet gevonden")
    if cur["system"]:
        raise HTTPException(400, "Het MFA-portaal wordt automatisch beheerd. Zet MFA bij de hosts uit om het te verwijderen.")
    db.execute("UPDATE hosts SET enabled=?, updated=? WHERE id=?", (0 if cur["enabled"] else 1, time.time(), hid))
    db.log("info", "hosts", f"Host #{hid} {'uitgeschakeld' if cur['enabled'] else 'ingeschakeld'}")
    await _apply("host aan/uit")
    return {"enabled": not cur["enabled"]}


class HostAdvancedIn(BaseModel):
    max_upload_mb: int | None = Field(None, ge=1, le=102400)    # leeg = geen limiet
    rate_limit: int | None = Field(None, ge=0, le=10000)         # leeg = standaard, 0 = uit


@app.put("/api/hosts/{hid}/advanced")
async def host_advanced(hid: int, b: HostAdvancedIn):
    cur = db.one("SELECT id, system FROM hosts WHERE id=?", (hid,))
    if not cur:
        raise HTTPException(404, "Host niet gevonden")
    if cur["system"]:
        raise HTTPException(400, "Het MFA-portaal wordt automatisch beheerd")
    db.execute("UPDATE hosts SET max_upload_mb=?, rate_limit=?, updated=? WHERE id=?",
               (b.max_upload_mb, b.rate_limit, time.time(), hid))
    db.log("info", "hosts", f"Host #{hid}: uploadlimiet {b.max_upload_mb or 'geen'} MB, "
           f"aanvragen/s {'standaard' if b.rate_limit is None else b.rate_limit}")
    await _apply("host-instellingen")
    return {"ok": True}


class HostTestIn(BaseModel):
    path: str | None = None
    ws_path: str | None = None


@app.post("/api/hosts/{hid}/test")
async def test_host(hid: int, b: HostTestIn):
    """Verbinding testen: rechtstreeks en via Traefik, gewone HTTP en (indien van toepassing) WebSocket."""
    h = next((x for x in _hosts_full() if x["id"] == hid), None)
    if not h:
        raise HTTPException(404, "Host niet gevonden")
    for p in (b.path, b.ws_path):
        if p and not PATH_RE.match(p):
            raise HTTPException(400, f"Ongeldig pad: {p}")
    return await hosttest.run(h, b.path, b.ws_path)


@app.delete("/api/hosts/{hid}")
async def delete_host(hid: int):
    h = db.one("SELECT h.subdomain, h.system, d.name FROM hosts h JOIN domains d ON d.id=h.domain_id WHERE h.id=?",
               (hid,))
    if not h:
        raise HTTPException(404, "Host niet gevonden")
    if h["system"]:
        raise HTTPException(400, "Het MFA-portaal wordt automatisch beheerd. Zet MFA bij de hosts uit om het te verwijderen.")
    db.execute("DELETE FROM hosts WHERE id=?", (hid,))
    db.log("info", "hosts", f"Verwijderd: {traefik_cfg.fqdn(h['subdomain'], h['name'])}")
    await _apply("host verwijderd")
    return {"ok": True}


# ---------------- domeinen ----------------
class DomainIn(BaseModel):
    name: str
    wildcard: bool = True
    manage_dns: bool = True
    dns_provider: str = Field("transip", pattern="^(transip|cloudflare)$")


def _check_provider(p: str):
    if p == "cloudflare" and not cf.configured:
        raise HTTPException(400, "Cloudflare is niet geconfigureerd: zet CF_API_TOKEN in .env en herstart")


@app.get("/api/domains")
async def list_domains():
    rows = db.query("SELECT * FROM domains ORDER BY name")
    cert_list = certs.list_certs()["certs"]
    for d in rows:
        d["hosts"] = db.one("SELECT COUNT(*) AS n FROM hosts WHERE domain_id=?", (d["id"],))["n"]
        c = certs.covers(cert_list, f"x.{d['name']}") if d["wildcard"] else certs.covers(cert_list, d["name"])
        d["cert"] = c
    return rows


@app.get("/api/transip/domains")
async def transip_domains():
    try:
        return {"domains": await transip.list_domains()}
    except TransIPError as e:
        raise HTTPException(502, str(e)) from None


@app.post("/api/domains")
async def add_domain(b: DomainIn):
    name = b.name.strip().lower().rstrip(".")
    if not DOMAIN_RE.match(name):
        raise HTTPException(400, "Ongeldige domeinnaam")
    if db.one("SELECT id FROM domains WHERE name=?", (name,)):
        raise HTTPException(409, "Domein bestaat al")
    _check_provider(b.dns_provider)
    if b.dns_provider == "cloudflare":
        try:
            await cf.zone_id(name)
        except CFError as e:
            raise HTTPException(400, str(e)) from None
    did = db.execute("INSERT INTO domains(name,wildcard,manage_dns,dns_provider,created) VALUES(?,?,?,?,?)",
                     (name, int(b.wildcard), int(b.manage_dns), b.dns_provider, time.time()))
    db.log("info", "domains", f"Domein toegevoegd: {name} (DNS: {b.dns_provider}, wildcard: {'ja' if b.wildcard else 'nee'})")
    traefik_cfg.write()
    return {"id": did}


@app.put("/api/domains/{did}")
async def update_domain(did: int, b: DomainIn):
    cur = db.one("SELECT * FROM domains WHERE id=?", (did,))
    if not cur:
        raise HTTPException(404, "Domein niet gevonden")
    if b.dns_provider != cur["dns_provider"]:
        _check_provider(b.dns_provider)
        if b.dns_provider == "transip":
            n = db.one("SELECT COUNT(*) AS n FROM hosts WHERE domain_id=? AND expose!='direct'", (did,))["n"]
            if n:
                raise HTTPException(409, f"{n} host(s) gebruiken nog Cloudflare-proxy/Tunnel; zet die eerst op Direct")
        else:
            try:
                await cf.zone_id(cur["name"])
            except CFError as e:
                raise HTTPException(400, str(e)) from None
        db.log("warn", "domains", f"{cur['name']}: DNS-provider {cur['dns_provider']} → {b.dns_provider}. "
                                  "Vergeet de nameservers bij TransIP niet aan te passen.")
    db.execute("UPDATE domains SET wildcard=?, manage_dns=?, dns_provider=? WHERE id=?",
               (int(b.wildcard), int(b.manage_dns), b.dns_provider, did))
    await _apply("domein bijgewerkt")
    return {"ok": True}


@app.delete("/api/domains/{did}")
async def delete_domain(did: int):
    d = db.one("SELECT * FROM domains WHERE id=?", (did,))
    if not d:
        raise HTTPException(404, "Domein niet gevonden")
    n = db.one("SELECT COUNT(*) AS n FROM hosts WHERE domain_id=?", (did,))["n"]
    if n:
        raise HTTPException(409, f"Er hangen nog {n} host(s) aan dit domein")
    db.execute("DELETE FROM domains WHERE id=?", (did,))
    db.log("info", "domains", f"Domein verwijderd: {d['name']}")
    traefik_cfg.write()
    return {"ok": True}


@app.get("/api/domains/{did}/dns")
async def domain_dns(did: int):
    d = db.one("SELECT * FROM domains WHERE id=?", (did,))
    if not d:
        raise HTTPException(404, "Domein niet gevonden")
    if d["dns_provider"] == "cloudflare":
        try:
            recs = await cf.list_dns(d["name"])
        except CFError as e:
            raise HTTPException(502, str(e)) from None
        entries = [{"name": r["name"], "type": r["type"], "content": r["content"],
                    "expire": "auto" if r.get("ttl") == 1 else r.get("ttl"), "proxied": r.get("proxied"),
                    "managed": (r.get("comment") or "") == config.CF_MARK} for r in recs]
        return {"domain": d["name"], "provider": "cloudflare", "entries": entries}
    try:
        entries = await transip.list_dns(d["name"])
    except TransIPError as e:
        raise HTTPException(502, str(e)) from None
    import json as _j
    managed = set(_j.loads(db.get_setting(f"dns_managed:{d['name']}", "[]")))
    for e in entries:
        e["managed"] = e["type"] == "A" and e["name"] in managed
    return {"domain": d["name"], "provider": "transip", "entries": entries}


# ---------------- Cloudflare ----------------
@app.get("/api/cloudflare/zones")
async def cf_zones():
    try:
        return {"zones": await cf.list_zones()}
    except CFError as e:
        raise HTTPException(502, str(e)) from None


@app.get("/api/cloudflare/status")
async def cf_status():
    out = {"configured": cf.configured, "read_only": config.CF_READ_ONLY, "tunnel_configured": bool(cf.tunnel),
           "access_emails": db.get_setting("cf_access_emails", "") or "",
           "cf_ips": worker.state.get("cf_ips") or traefik_cfg.CF_IPS,
           "docker_subnet": config.DOCKER_SUBNET, "origin": config.TUNNEL_ORIGIN,
           "tunnel": None, "ingress": [], "errors": []}
    if cf.configured and cf.tunnel:
        try:
            out["tunnel"] = await cf.tunnel_info()
            out["ingress"] = await cf.tunnel_ingress()
        except CFError as e:
            out["errors"].append(str(e))
    return out


class AccessIn(BaseModel):
    emails: str


@app.put("/api/cloudflare/access-emails")
async def cf_set_emails(b: AccessIn):
    items = [e.strip().lower() for e in re.split(r"[,\s;]+", b.emails) if e.strip()]
    for e in items:
        if not re.match(r"^(@[a-z0-9.-]+\.[a-z]{2,}|[^@\s]+@[a-z0-9.-]+\.[a-z]{2,})$", e):
            raise HTTPException(400, f"Ongeldig e-mailadres of domein: {e}")
    db.set_setting("cf_access_emails", ",".join(items))
    db.log("info", "access", f"Toegestane Access-gebruikers bijgewerkt ({len(items)})")
    return {"result": await worker.sync_dns()}


@app.post("/api/dns/sync")
async def dns_sync():
    return {"result": await worker.sync_dns()}


# ---------------- Proxmox ----------------
class PveIn(BaseModel):
    name: str
    url: str
    token_id: str
    token_secret: str
    verify_ssl: bool = False


def _pve_public(cl: dict) -> dict:
    cl = dict(cl)
    cl["token_secret"] = "••••••" if cl.get("token_secret") else ""
    return cl


@app.get("/api/pve")
async def list_pve():
    return [_pve_public(c) for c in db.query("SELECT * FROM pve_clusters ORDER BY name")]


@app.post("/api/pve/test")
async def test_pve(b: PveIn):
    try:
        return await proxmox.test({**b.model_dump(), "id": 0})
    except httpx.HTTPStatusError as e:
        raise HTTPException(502, f"Proxmox gaf {e.response.status_code}: controleer token-ID/secret en rechten") from None
    except httpx.HTTPError as e:
        raise HTTPException(502, f"Kan Proxmox niet bereiken: {e}") from None


@app.post("/api/pve")
async def add_pve(b: PveIn):
    if not b.url.startswith("https://"):
        raise HTTPException(400, "URL moet beginnen met https:// (bijv. https://192.168.2.90:8006)")
    pid = db.execute("INSERT INTO pve_clusters(name,url,token_id,token_secret,verify_ssl,created) VALUES(?,?,?,?,?,?)",
                     (b.name.strip(), b.url.strip().rstrip("/"), b.token_id.strip(), b.token_secret.strip(),
                      int(b.verify_ssl), time.time()))
    db.log("info", "proxmox", f"Proxmox-koppeling toegevoegd: {b.name}")
    await worker.sync_guests()
    return {"id": pid}


@app.delete("/api/pve/{pid}")
async def del_pve(pid: int):
    db.execute("DELETE FROM pve_clusters WHERE id=?", (pid,))
    db.log("info", "proxmox", f"Proxmox-koppeling #{pid} verwijderd")
    return {"ok": True}


@app.get("/api/pve/guests")
async def pve_guests(refresh: bool = False):
    if refresh or worker.state["guests_checked"] is None:
        await worker.sync_guests()
    published = {}
    for h in db.query("SELECT h.id, h.pve_cluster, h.pve_type, h.pve_vmid, h.subdomain, d.name AS domain "
                      "FROM hosts h JOIN domains d ON d.id=h.domain_id WHERE h.pve_vmid IS NOT NULL"):
        published.setdefault((h["pve_cluster"], h["pve_type"], h["pve_vmid"]), []).append(
            traefik_cfg.fqdn(h["subdomain"], h["domain"]))
    guests = []
    for g in worker.state["guests"]:
        g = dict(g)
        g["published"] = published.get((g["cluster_id"], g["type"], g["vmid"]), [])
        guests.append(g)
    return {"guests": guests, "errors": worker.state["guests_errors"], "checked": worker.state["guests_checked"]}


# ---------------- MFA (Authelia) ----------------
def _mfa_err(e: authelia.MFAError):
    raise HTTPException(400, str(e)) from None


@app.get("/api/mfa")
async def mfa_status():
    portals = db.query("SELECT h.id, h.subdomain, h.expose, d.name AS domain FROM hosts h JOIN domains d "
                       "ON d.id=h.domain_id WHERE h.system=?", (authelia.SYSTEM_PORTAL,))
    for p in portals:
        p["fqdn"] = traefik_cfg.fqdn(p["subdomain"], p["domain"])
    hosts = [{"id": h["id"], "fqdn": traefik_cfg.fqdn(h["subdomain"], h["domain"]), "bypass": h["mfa_bypass"],
              "cf_access": bool(h["cf_access"])} for h in authelia.mfa_hosts()]
    act = activity.timeline(hours=24, limit=1)
    return {"health": await authelia.health(), "settings": authelia.settings(), "users": authelia.users(),
            "problems_24h": act["problems_24h"], "mail_problem": act["mail_problem"],
            "active_bans": sum(1 for b in act["bans"] if b["active"]),
            "portals": portals, "hosts": hosts, "has_notifications": bool(authelia.notifications(10))}


class MfaSettingsIn(BaseModel):
    mfa_portal_sub: str | None = None
    trusted_lan: str | None = None
    trusted_exclude: str | None = None
    sess_expiration_h: str | None = None
    sess_inactivity_m: str | None = None
    sess_remember_d: str | None = None
    reg_max_retries: str | None = None
    reg_find_m: str | None = None
    reg_ban_m: str | None = None
    code_lifespan_m: str | None = None
    smtp_host: str | None = None
    smtp_port: str | None = None
    smtp_security: str | None = None
    smtp_user: str | None = None
    smtp_pass: str | None = None
    smtp_clear_pass: bool = False
    smtp_sender: str | None = None
    smtp_identifier: str | None = None


@app.put("/api/mfa/settings")
async def mfa_save(b: MfaSettingsIn):
    data = b.model_dump()
    if data.get("trusted_lan") is not None and not data["trusted_lan"].strip():
        raise HTTPException(400, "Vertrouwd LAN mag niet leeg zijn (bijv. 192.168.2.0/24)")
    try:
        authelia.save_settings(data)
    except authelia.MFAError as e:
        _mfa_err(e)
    db.log("info", "mfa", "MFA-instellingen opgeslagen")
    await _apply("MFA-instellingen")
    return {"ok": True}


class MfaUserIn(BaseModel):
    username: str | None = None
    displayname: str | None = None
    email: str | None = None
    password: str | None = None
    disabled: bool | None = None


@app.post("/api/mfa/users")
async def mfa_add_user(b: MfaUserIn):
    try:
        authelia.add_user(b.username or "", b.displayname or "", b.email or "", b.password or "")
    except authelia.MFAError as e:
        _mfa_err(e)
    await _apply("MFA-gebruiker toegevoegd")
    return {"ok": True}


@app.put("/api/mfa/users/{username}")
async def mfa_update_user(username: str, b: MfaUserIn):
    try:
        authelia.update_user(username, b.displayname, b.email, b.password or None, b.disabled)
    except authelia.MFAError as e:
        _mfa_err(e)
    await _apply("MFA-gebruiker bijgewerkt")
    return {"ok": True}


@app.delete("/api/mfa/users/{username}")
async def mfa_delete_user(username: str):
    try:
        authelia.delete_user(username)
    except authelia.MFAError as e:
        _mfa_err(e)
    await _apply("MFA-gebruiker verwijderd")
    return {"ok": True}


@app.post("/api/mfa/users/{username}/reset")
async def mfa_reset(username: str):
    try:
        return {"result": authelia.reset_2fa(username)}
    except authelia.MFAError as e:
        _mfa_err(e)


@app.get("/api/mfa/activity")
async def mfa_activity(hours: int = 72, user: str = "", problems: bool = False):
    return activity.timeline(hours=max(1, min(hours, 24 * 30)), user=user or None, problems_only=problems)


class UnbanIn(BaseModel):
    kind: str = Field(..., pattern="^(user|ip)$")
    value: str


@app.post("/api/mfa/unban")
async def mfa_unban(b: UnbanIn):
    try:
        n = activity.unban(b.kind, b.value.strip())
    except authelia.MFAError as e:
        _mfa_err(e)
    db.log("warn", "mfa", f"Blokkade opgeheven: {'gebruiker' if b.kind == 'user' else 'IP'} {b.value} ({n})")
    return {"result": f"{b.value} gedeblokkeerd" if n else "Geen actieve blokkade gevonden"}


@app.get("/api/mfa/notifications", response_class=PlainTextResponse)
async def mfa_notifications():
    return authelia.notifications()


class TestMailIn(BaseModel):
    to: str


@app.post("/api/mfa/testmail")
async def mfa_testmail(b: TestMailIn):
    try:
        return {"result": await asyncio.to_thread(authelia.send_test, b.to)}
    except authelia.MFAError as e:
        _mfa_err(e)


# ---------------- Beveiliging (CrowdSec, blacklists, landen) ----------------
def _sec_err(e):
    raise HTTPException(400, str(e)) from None


@app.get("/api/security")
async def sec_status():
    s = security.settings()
    gate = await security.gate_status()
    cs = await security.crowdsec.health()
    hosts = [{"id": h["id"], "fqdn": traefik_cfg.fqdn(h["subdomain"], h["domain"]), "shield": bool(h["shield"]),
              "system": h["system"]} for h in db.query(
        "SELECT h.id, h.subdomain, h.shield, h.system, d.name AS domain FROM hosts h JOIN domains d ON d.id=h.domain_id "
        "WHERE h.enabled=1 ORDER BY d.name, h.subdomain")]
    warn = []
    counts = (gate.get("counts") or {}) if gate.get("up") else {}
    total = sum(v for k, v in counts.items() if k != "docker-ip")
    if counts.get("docker-ip", 0) > 20 and counts["docker-ip"] > total * 0.5:
        warn.append("De gate ziet vooral het interne Docker-adres als bezoeker. Docker verbergt dan het echte IP "
                    "(userland-proxy); blokkades werken dan niet goed. Zie README → Beveiliging.")
    if s["country_mode"] != "off" and gate.get("up") and not (gate.get("geo") or {}).get("loaded"):
        warn.append("Landblokkering staat aan, maar er is (nog) geen landendatabase geladen.")
    return {"settings": s, "gate": gate, "crowdsec": cs, "lists": security.lists_info(), "hosts": hosts,
            "europe": security.EUROPE, "warnings": warn}


class SecIn(BaseModel):
    enabled: bool | None = None
    crowdsec: bool | None = None
    country_mode: str | None = None
    countries: list[str] | None = None
    allow_unknown: bool | None = None
    allow: str | None = None
    deny: str | None = None
    lists: list[str] | None = None


@app.put("/api/security")
async def sec_save(b: SecIn):
    data = {k: v for k, v in b.model_dump().items() if v is not None}
    try:
        security.save(data)
    except security.SecError as e:
        _sec_err(e)
    db.log("info", "beveiliging", "Beveiligingsinstellingen opgeslagen"
           + (f" (beveiliging {'aan' if data['enabled'] else 'uit'})" if "enabled" in data else ""))
    await _apply("beveiliging")
    if data.get("lists"):
        asyncio.create_task(security.update_lists())
    if data.get("country_mode") in ("block", "allow"):
        asyncio.create_task(security.update_geoip())
    return {"ok": True}


class SecHostIn(BaseModel):
    shield: bool


@app.put("/api/security/hosts/{hid}")
async def sec_host(hid: int, b: SecHostIn):
    if not db.one("SELECT id FROM hosts WHERE id=?", (hid,)):
        raise HTTPException(404, "Host niet gevonden")
    db.execute("UPDATE hosts SET shield=?, updated=? WHERE id=?", (int(b.shield), time.time(), hid))
    await _apply("beveiliging per host")
    return {"ok": True}


class IpIn(BaseModel):
    ip: str


@app.post("/api/security/allow")
async def sec_allow(b: IpIn):
    try:
        security.add_to("allow", b.ip.strip())
    except security.SecError as e:
        _sec_err(e)
    db.log("info", "beveiliging", f"Altijd toestaan: {b.ip.strip()}")
    await _apply("beveiliging")
    return {"ok": True}


@app.post("/api/security/deny")
async def sec_deny(b: IpIn):
    try:
        security.add_to("deny", b.ip.strip())
    except security.SecError as e:
        _sec_err(e)
    db.log("warn", "beveiliging", f"Handmatig geblokkeerd: {b.ip.strip()}")
    await _apply("beveiliging")
    return {"ok": True}


@app.post("/api/security/unban")
async def sec_unban(b: IpIn):
    try:
        n = await security.crowdsec.unban(b.ip.strip())
    except (security.SecError, ValueError, httpx.HTTPError) as e:
        _sec_err(e)
    return {"result": f"{n} blokkade(s) opgeheven voor {b.ip.strip()}" if n else "Geen actieve CrowdSec-blokkade gevonden"}


@app.get("/api/security/alerts")
async def sec_alerts(hours: int = 72):
    try:
        return {"alerts": await security.crowdsec.local_alerts(hours=max(1, min(hours, 720)))}
    except (security.SecError, httpx.HTTPError) as e:
        return {"alerts": [], "error": str(e)}


@app.get("/api/security/blocks")
async def sec_blocks():
    return {"blocks": security.recent_blocks()}


@app.get("/api/security/stats")
async def sec_stats():
    return await asyncio.to_thread(blockstats.summary)


@app.get("/api/security/lookup")
async def sec_lookup(ip: str):
    try:
        return await security.gate_lookup(ip.strip())
    except (security.SecError, httpx.HTTPError) as e:
        _sec_err(e)


@app.post("/api/security/update-lists")
async def sec_update_lists():
    return {"result": await security.update_lists(force=True) + [await security.update_geoip()]}


# ---------------- poortscan ----------------
@app.get("/api/scan")
async def scan_ports(host: str, ports: str = "", tags: str = ""):
    extra = [int(p) for p in re.findall(r"\d{1,5}", ports)]
    hints = scan.tag_hints([t for t in tags.split(";") if t])
    extra += [h["port"] for h in hints]
    try:
        found = await scan.scan(host.strip(), extra)
    except ValueError as e:
        raise HTTPException(400, str(e)) from None
    # voorstel: eerst een tag-hint, anders de eerste webpoort die niet gevoelig is
    suggest = None
    for h in hints:
        hit = next((f for f in found if f["port"] == h["port"]), None)
        suggest = {"port": h["port"], "scheme": h["scheme"] or (hit or {}).get("scheme") or "http", "source": "tag"}
        break
    if not suggest:
        hit = next((f for f in found if f["web"] and not f["sensitive"]), None)
        if hit:
            suggest = {"port": hit["port"], "scheme": hit["scheme"], "source": "scan"}
    return {"host": host, "found": found, "suggest": suggest, "scanned": len(set(scan.COMMON_PORTS + extra))}


# ---------------- certificaten / traefik / log ----------------
@app.get("/api/certs")
async def get_certs():
    return certs.list_certs()


@app.get("/api/traefik/config", response_class=PlainTextResponse)
async def traefik_config():
    return traefik_cfg.read()


@app.get("/api/traefik/status")
async def traefik_status():
    try:
        async with httpx.AsyncClient(timeout=5) as c:
            r = await c.get(f"{config.TRAEFIK_API}/api/http/routers")
            r.raise_for_status()
        routers = [{"name": x["name"], "rule": x.get("rule"), "status": x.get("status"),
                    "errors": x.get("error") or []} for x in r.json() if x.get("provider") == "file"]
        return {"up": True, "routers": routers}
    except Exception as e:  # noqa: BLE001
        return {"up": False, "error": str(e), "routers": []}


@app.get("/api/log")
async def get_log(limit: int = 200):
    return db.query("SELECT * FROM log ORDER BY id DESC LIMIT ?", (min(limit, 1000),))


@app.get("/api/settings")
async def get_settings():
    return {
        "transip_login": config.TRANSIP_LOGIN,
        "transip_key_present": config.TRANSIP_KEY_PATH.is_file(),
        "transip_read_only": config.TRANSIP_READ_ONLY,
        "allowed_nets": config.ALLOWED_NETS,
        "intervals": {"health": config.HEALTH_INTERVAL, "pve": config.PVE_SYNC_INTERVAL, "ddns": config.DDNS_INTERVAL},
        "sensitive_ports": config.SENSITIVE_PORTS,
        "cloudflare": {"configured": cf.configured, "tunnel": bool(cf.tunnel), "read_only": config.CF_READ_ONLY},
        "expose_modes": config.EXPOSE_MODES,
    }


@app.post("/api/settings/test-cloudflare")
async def test_cloudflare():
    try:
        zones = await cf.list_zones()
        res = {"ok": True, "zones": [z["name"] for z in zones]}
        if cf.tunnel:
            res["tunnel"] = (await cf.tunnel_info())["status"]
        return res
    except CFError as e:
        raise HTTPException(502, str(e)) from None


@app.post("/api/settings/test-transip")
async def test_transip():
    try:
        doms = await transip.list_domains()
        return {"ok": True, "domains": doms}
    except TransIPError as e:
        raise HTTPException(502, str(e)) from None


# ---------------- UI ----------------
class NoCacheStatic(StaticFiles):
    """Browser moet na een update altijd de nieuwe JS/CSS ophalen."""
    async def get_response(self, path, scope):
        resp = await super().get_response(path, scope)
        resp.headers["Cache-Control"] = "no-cache"
        return resp


app.mount("/static", NoCacheStatic(directory=STATIC), name="static")


def _asset_version() -> str:
    import hashlib
    h = hashlib.sha1()
    for f in ("app.js", "style.css"):
        h.update((STATIC / f).read_bytes())
    return h.hexdigest()[:10]


@app.get("/")
async def index():
    from fastapi.responses import HTMLResponse
    v = _asset_version()
    html = (STATIC / "index.html").read_text()
    html = html.replace("/static/app.js", f"/static/app.js?v={v}").replace("/static/style.css", f"/static/style.css?v={v}")
    return HTMLResponse(html, headers={"Cache-Control": "no-cache"})


# ---------------- SSO-apps (OIDC via Authelia) ----------------
def _oidc_err(e: oidc.OIDCError):
    raise HTTPException(400, str(e)) from None


def _oidc_apply():
    """Portalen aanpassen en Authelia-config schrijven (Authelia herstart even)."""
    try:
        authelia.ensure_portals()
    except authelia.MFAError as e:
        db.log("error", "mfa", str(e))
    traefik_cfg.write()
    authelia.write()


def _oidc_view(c: dict) -> dict:
    portal = authelia.portal_fqdn(c["domain"])
    return {**c, "issuer": f"https://{portal}",
            "discovery": f"https://{portal}/.well-known/openid-configuration",
            "authorize": f"https://{portal}/api/oidc/authorization",
            "token": f"https://{portal}/api/oidc/token",
            "userinfo": f"https://{portal}/api/oidc/userinfo"}


@app.get("/api/oidc")
async def oidc_status():
    return {"clients": [_oidc_view(c) for c in oidc.clients()],
            "domains": [d["name"] for d in db.query("SELECT name FROM domains ORDER BY name")],
            "policies": oidc.POLICIES, "users": authelia.active_users(),
            "health": await authelia.health()}


class OidcIn(BaseModel):
    name: str | None = None
    client_id: str | None = None
    domain: str | None = None
    redirect_uris: str | None = None
    policy: str | None = None
    app: str | None = None


@app.post("/api/oidc/clients")
async def oidc_add(b: OidcIn):
    if not authelia.active_users():
        raise HTTPException(400, "Voeg eerst een gebruiker toe op het tabblad Instellingen")
    try:
        c, secret = oidc.create(b.name or "", b.domain or "", b.redirect_uris or "", b.policy or "two_factor",
                                b.app or "generic", b.client_id)
    except oidc.OIDCError as e:
        _oidc_err(e)
    _oidc_apply()
    return {"client": _oidc_view(c), "secret": secret}


@app.put("/api/oidc/clients/{cid}")
async def oidc_update(cid: str, b: OidcIn):
    try:
        c = oidc.update(cid, b.name, b.redirect_uris, b.policy, b.domain)
    except oidc.OIDCError as e:
        _oidc_err(e)
    _oidc_apply()
    return {"client": _oidc_view(c)}


@app.post("/api/oidc/clients/{cid}/secret")
async def oidc_rotate(cid: str):
    try:
        secret = oidc.rotate(cid)
    except oidc.OIDCError as e:
        _oidc_err(e)
    _oidc_apply()
    return {"secret": secret}


@app.delete("/api/oidc/clients/{cid}")
async def oidc_delete(cid: str):
    try:
        oidc.delete(cid)
    except oidc.OIDCError as e:
        _oidc_err(e)
    _oidc_apply()
    return {"ok": True}


# ---------------- meldingen ----------------
@app.get("/api/notify")
async def notify_get():
    return notify.public()


@app.put("/api/notify")
async def notify_put(data: dict = Body(...)):
    try:
        notify.save(data)
    except notify.NotifyError as e:
        raise HTTPException(400, str(e)) from None
    db.log("info", "meldingen", "Instellingen voor meldingen opgeslagen")
    return notify.public()


@app.post("/api/notify/test")
async def notify_test(data: dict = Body(...)):
    ch = data.get("channel")
    if ch not in notify.CHANNELS:
        raise HTTPException(400, "Onbekend kanaal")
    res = await notify.send("Testmelding", "Dit is een testmelding van het Homelab Proxy-dashboard. "
                            "Komt deze aan, dan werken meldingen via dit kanaal.", only=ch)
    if res and "mislukt" in res[0]:
        raise HTTPException(400, res[0])
    return {"result": res}


# ---------------- updates ----------------
@app.get("/api/system/update")
async def update_info():
    return updater.info()


@app.post("/api/system/update/check")
async def update_check():
    return await updater.check()


@app.post("/api/system/update/start")
async def update_start():
    try:
        updater.request("update")
    except updater.UpdateError as e:
        raise HTTPException(400, str(e)) from None
    return updater.info()


@app.get("/api/system/images")
async def images_info():
    return await images.ensure()


@app.post("/api/system/images/check")
async def images_check():
    return await images.refresh(force=True)


@app.post("/api/system/containers/update")
async def containers_update():
    try:
        updater.request("containers")
    except updater.UpdateError as e:
        raise HTTPException(400, str(e)) from None
    return updater.info()


# ---------------- back-ups ----------------
@app.get("/api/backups")
async def backups_list():
    return {"items": backup.list_backups(), "settings": backup.settings(), "age_hours": backup.last_age_hours(),
            "helper": updater.HELPER_ALIVE.exists(), "status": updater.status()}


@app.post("/api/backups")
async def backups_create():
    try:
        item = await asyncio.to_thread(backup.create, "handmatig")
    except backup.BackupError as e:
        raise HTTPException(500, str(e)) from None
    return item


@app.put("/api/backups/settings")
async def backups_settings(data: dict = Body(...)):
    try:
        backup.save_settings(bool(data.get("enabled")), int(data.get("keep", 7)))
    except (backup.BackupError, TypeError, ValueError) as e:
        raise HTTPException(400, str(e) if isinstance(e, backup.BackupError) else "Ongeldige waarde") from None
    return backup.settings()


@app.post("/api/backups/upload")
async def backups_upload(request: Request):
    data = await request.body()
    try:
        return await asyncio.to_thread(backup.store_upload, data)
    except backup.BackupError as e:
        raise HTTPException(400, str(e)) from None


@app.get("/api/backups/{name}/download")
async def backups_download(name: str):
    try:
        p = backup.path_of(name)
    except backup.BackupError as e:
        raise HTTPException(404, str(e)) from None
    return FileResponse(p, media_type="application/gzip", filename=name)


@app.delete("/api/backups/{name}")
async def backups_delete(name: str):
    try:
        backup.delete(name)
    except backup.BackupError as e:
        raise HTTPException(404, str(e)) from None
    return {"ok": True}


@app.post("/api/backups/{name}/restore")
async def backups_restore(name: str):
    try:
        await asyncio.to_thread(backup.validate_archive, backup.path_of(name))
        updater.request("restore", name)
    except (backup.BackupError, updater.UpdateError) as e:
        raise HTTPException(400, str(e)) from None
    return {"ok": True}
