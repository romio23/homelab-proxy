"""SSO-apps (OpenID Connect): Authelia als identiteitsprovider voor apps als Proxmox, Synology, Nextcloud en Grafana.

Per app bewaren we een 'client' (client-ID, hash van het geheim, redirect-URL's). Het geheim zelf zien we
maar één keer: bij aanmaken of vernieuwen. De uitgever (issuer) is het inlogportaal van het gekozen domein."""
import base64
import hashlib
import json
import re
import secrets
import time
from urllib.parse import urlparse

from . import db

ITERATIONS = 310000
POLICIES = {"one_factor": "Alleen wachtwoord", "two_factor": "Wachtwoord + tweede factor (aanbevolen)"}
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,48}$")

db.execute("""CREATE TABLE IF NOT EXISTS oidc_clients (
    client_id   TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    domain      TEXT NOT NULL,
    redirect    TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    policy      TEXT NOT NULL DEFAULT 'two_factor',
    app         TEXT NOT NULL DEFAULT 'generic',
    created     REAL NOT NULL
)""")


class OIDCError(Exception):
    pass


# ---------------- geheimen ----------------
def _ab64(b: bytes) -> str:
    """Aangepaste base64 zoals Authelia/passlib die in een crypt-hash gebruikt: '+' wordt '.', geen '='."""
    return base64.b64encode(b).decode().rstrip("=").replace("+", ".")


def hash_secret(secret: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha512", secret.encode(), salt, ITERATIONS, dklen=64)
    return f"$pbkdf2-sha512${ITERATIONS}${_ab64(salt)}${_ab64(dk)}"


def new_secret() -> str:
    return secrets.token_urlsafe(48)


def generate_key_pem() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


# ---------------- clients ----------------
def _row(r: dict) -> dict:
    return {"client_id": r["client_id"], "name": r["name"], "domain": r["domain"], "app": r["app"],
            "redirect_uris": [u for u in r["redirect"].split("\n") if u], "policy": r["policy"],
            "created": r["created"]}


def clients() -> list[dict]:
    return [_row(r) for r in db.query("SELECT * FROM oidc_clients ORDER BY name COLLATE NOCASE")]


def client_domains() -> list[str]:
    return sorted({r["domain"] for r in db.query("SELECT DISTINCT domain FROM oidc_clients")})


def _clean_uris(text) -> list[str]:
    items = text if isinstance(text, list) else re.split(r"[\s,]+", text or "")
    out = []
    for u in items:
        u = u.strip()
        if not u:
            continue
        p = urlparse(u)
        if p.scheme not in ("http", "https") or not p.netloc or " " in u:
            raise OIDCError(f"Ongeldige redirect-URL '{u}' (begin met https://)")
        if u not in out:
            out.append(u)
    if not out:
        raise OIDCError("Vul minstens één redirect-URL in")
    return out


def _domain_ok(domain: str) -> str:
    domain = (domain or "").strip().lower()
    if not db.one("SELECT id FROM domains WHERE name=?", (domain,)):
        raise OIDCError("Kies een domein dat in de proxy is toegevoegd")
    return domain


def _slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return s[:40] or "app"


def create(name: str, domain: str, redirect_uris, policy: str = "two_factor", app: str = "generic",
           client_id: str | None = None) -> tuple[dict, str]:
    name = (name or "").strip()
    if not name:
        raise OIDCError("Geef de app een naam")
    domain = _domain_ok(domain)
    uris = _clean_uris(redirect_uris)
    if policy not in POLICIES:
        raise OIDCError("Onbekend beveiligingsniveau")
    cid = (client_id or "").strip().lower() or _slug(name)
    if not ID_RE.match(cid):
        raise OIDCError("Client-ID: 2–49 tekens, a-z, 0-9, punt, '-' of '_'")
    if db.one("SELECT client_id FROM oidc_clients WHERE client_id=?", (cid,)):
        raise OIDCError(f"Client-ID '{cid}' bestaat al")
    secret = new_secret()
    db.execute("INSERT INTO oidc_clients(client_id,name,domain,redirect,secret_hash,policy,app,created) "
               "VALUES(?,?,?,?,?,?,?,?)",
               (cid, name, domain, "\n".join(uris), hash_secret(secret), policy, app[:20] or "generic", time.time()))
    db.log("info", "mfa", f"SSO-app toegevoegd: {name} ({cid})")
    return _row(db.one("SELECT * FROM oidc_clients WHERE client_id=?", (cid,))), secret


def update(client_id: str, name: str | None, redirect_uris, policy: str | None, domain: str | None) -> dict:
    cur = db.one("SELECT * FROM oidc_clients WHERE client_id=?", (client_id,))
    if not cur:
        raise OIDCError("SSO-app niet gevonden")
    uris = _clean_uris(redirect_uris) if redirect_uris is not None else cur["redirect"].split("\n")
    pol = policy or cur["policy"]
    if pol not in POLICIES:
        raise OIDCError("Onbekend beveiligingsniveau")
    dom = _domain_ok(domain) if domain else cur["domain"]
    db.execute("UPDATE oidc_clients SET name=?, redirect=?, policy=?, domain=? WHERE client_id=?",
               ((name or cur["name"]).strip(), "\n".join(uris), pol, dom, client_id))
    db.log("info", "mfa", f"SSO-app bijgewerkt: {client_id}")
    return _row(db.one("SELECT * FROM oidc_clients WHERE client_id=?", (client_id,)))


def rotate(client_id: str) -> str:
    if not db.one("SELECT client_id FROM oidc_clients WHERE client_id=?", (client_id,)):
        raise OIDCError("SSO-app niet gevonden")
    secret = new_secret()
    db.execute("UPDATE oidc_clients SET secret_hash=? WHERE client_id=?", (hash_secret(secret), client_id))
    db.log("warn", "mfa", f"Nieuw geheim voor SSO-app {client_id}")
    return secret


def delete(client_id: str) -> None:
    if not db.one("SELECT client_id FROM oidc_clients WHERE client_id=?", (client_id,)):
        raise OIDCError("SSO-app niet gevonden")
    db.execute("DELETE FROM oidc_clients WHERE client_id=?", (client_id,))
    db.log("info", "mfa", f"SSO-app verwijderd: {client_id}")


# ---------------- Authelia-configuratie ----------------
def config_block(sec: dict) -> dict | None:
    """Het blok identity_providers.oidc voor Authelia; None zolang er geen apps zijn."""
    rows = db.query("SELECT * FROM oidc_clients ORDER BY client_id")
    if not rows:
        return None
    return {"oidc": {
        "hmac_secret": sec["oidc_hmac"],
        "jwks": [{"key_id": "homelab-proxy", "algorithm": "RS256", "use": "sig", "key": sec["oidc_key"]}],
        "cors": {"endpoints": ["authorization", "token", "revocation", "introspection", "userinfo"],
                 "allowed_origins_from_client_redirect_uris": True},
        "clients": [_client_cfg(r) for r in rows]}}


# Per app de instellingen die de officiële Authelia-handleidingen aanraden:
# (methode om het geheim te sturen, PKCE S256 verplicht)
APP_PROFILES = {
    "proxmox": ("client_secret_basic", True),
    "synology": ("client_secret_post", False),
    "nextcloud": ("client_secret_post", True),
    "grafana": ("client_secret_basic", True),
    "generic": ("client_secret_basic", False),
}


def _client_cfg(r: dict) -> dict:
    method, pkce = APP_PROFILES.get(r["app"], APP_PROFILES["generic"])
    c = {
        "client_id": r["client_id"], "client_name": r["name"], "client_secret": r["secret_hash"],
        "public": False, "authorization_policy": r["policy"], "consent_mode": "implicit",
        "redirect_uris": r["redirect"].split("\n"),
        "scopes": ["openid", "profile", "email", "groups"],
        "grant_types": ["authorization_code"], "response_types": ["code"],
        "access_token_signed_response_alg": "none", "userinfo_signed_response_alg": "none",
        "token_endpoint_auth_method": method,
    }
    if pkce:
        c["require_pkce"] = True
        c["pkce_challenge_method"] = "S256"
    return c


def secrets_extra(existing: dict) -> dict:
    """Vult ontbrekende OIDC-geheimen aan; geeft de bijgewerkte dict terug."""
    if not existing.get("oidc_hmac"):
        existing["oidc_hmac"] = secrets.token_urlsafe(64)
    if not existing.get("oidc_key"):
        existing["oidc_key"] = generate_key_pem()
    return existing
