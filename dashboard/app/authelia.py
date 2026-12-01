"""Authelia (MFA via Traefik forwardAuth): configuratie, gebruikers, portalen en beheer."""
import hashlib
import ipaddress
import json
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import tempfile
import time
from email.message import EmailMessage
from pathlib import Path

import bcrypt
import httpx
import yaml

from . import config, db, oidc

DIR = Path(os.environ.get("AUTHELIA_DIR", "./authelia"))
INTERNAL = os.environ.get("AUTHELIA_INTERNAL", "http://authelia:9091").rstrip("/")
CONTAINER_DIR = "/config"           # zo ziet de Authelia-container dezelfde map
PORTAL_PORT = 9091
SYSTEM_PORTAL = "authelia-portal"

DEFAULTS = {
    "mfa_portal_sub": "auth",
    "trusted_lan": "192.168.2.0/24",
    "trusted_exclude": "192.168.2.1/32",
    "sess_expiration_h": "12",
    "sess_inactivity_m": "120",
    "sess_remember_d": "30",
    "reg_max_retries": "5",
    "reg_find_m": "10",
    "reg_ban_m": "15",
    "code_lifespan_m": "15",
    "smtp_host": "", "smtp_port": "587", "smtp_security": "starttls",
    "smtp_user": "", "smtp_pass": "", "smtp_sender": "", "smtp_identifier": "",
}
INT_KEYS = {"sess_expiration_h": (1, 24 * 30), "sess_inactivity_m": (5, 60 * 24 * 7), "sess_remember_d": (0, 365),
            "reg_max_retries": (1, 50), "code_lifespan_m": (1, 60), "reg_find_m": (1, 1440), "reg_ban_m": (1, 10080), "smtp_port": (1, 65535)}

db.execute("""CREATE TABLE IF NOT EXISTS mfa_users (
    username    TEXT PRIMARY KEY,
    displayname TEXT NOT NULL,
    email       TEXT NOT NULL,
    password    TEXT NOT NULL,
    disabled    INTEGER NOT NULL DEFAULT 0,
    created     REAL NOT NULL
)""")


class MFAError(Exception):
    pass


# ---------------- instellingen ----------------
def get(key: str) -> str:
    v = db.get_setting(key)
    return DEFAULTS.get(key, "") if v is None else v


def settings(public: bool = True) -> dict:
    out = {k: get(k) for k in DEFAULTS}
    if public:
        out["smtp_pass_set"] = bool(out.pop("smtp_pass"))
    return out


def _nets(text: str, field: str) -> list[str]:
    out = []
    for p in re.split(r"[,\s;]+", text or ""):
        if not p:
            continue
        try:
            out.append(str(ipaddress.ip_network(p, strict=False)))
        except ValueError:
            raise MFAError(f"{field}: ongeldig netwerk '{p}' (gebruik bijv. 192.168.2.0/24)") from None
    return out


def save_settings(data: dict) -> None:
    clean = {}
    for k, v in data.items():
        if k not in DEFAULTS or v is None:
            continue
        v = str(v).strip()
        if k in INT_KEYS:
            lo, hi = INT_KEYS[k]
            if not v.isdigit() or not lo <= int(v) <= hi:
                raise MFAError(f"{k}: kies een getal tussen {lo} en {hi}")
        if k == "mfa_portal_sub" and not re.match(r"^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$", v):
            raise MFAError("Portaalnaam: alleen a-z, 0-9 en '-' (bijv. auth)")
        if k == "trusted_lan":
            v = ", ".join(_nets(v, "Vertrouwd LAN"))
        if k == "trusted_exclude":
            v = ", ".join(_nets(v, "Uitzonderingen"))
        if k == "smtp_security" and v not in ("starttls", "tls", "none"):
            raise MFAError("Beveiliging moet starttls, tls of none zijn")
        if k == "smtp_host" and v and not re.match(r"^[A-Za-z0-9.\-]{1,253}$", v):
            raise MFAError("Ongeldige SMTP-server")
        if k == "smtp_sender" and v and not re.search(r"[^@\s<]+@[^@\s>]+\.[a-z]{2,}", v, re.I):
            raise MFAError("Afzender moet een e-mailadres bevatten, bijv. Homelab <noreply@domein.nl>")
        if k == "smtp_pass" and v == "":
            continue          # leeg = ongewijzigd laten
        clean[k] = v
    if clean.get("mfa_portal_sub") and clean["mfa_portal_sub"] != get("mfa_portal_sub"):
        clash = db.query("SELECT h.id FROM hosts h WHERE h.subdomain=? AND (h.system IS NULL OR h.system='')",
                         (clean["mfa_portal_sub"],))
        if clash:
            raise MFAError(f"'{clean['mfa_portal_sub']}' is al als host in gebruik op een domein")
    for k, v in clean.items():
        db.set_setting(k, v)
    if data.get("smtp_clear_pass"):
        db.set_setting("smtp_pass", "")


def trusted_lan() -> list[str]:
    return _nets(get("trusted_lan"), "Vertrouwd LAN")


def trusted_exclude() -> list[str]:
    return _nets(get("trusted_exclude"), "Uitzonderingen")


# ---------------- gebruikers ----------------
USER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", re.I)


def hash_pw(pw: str) -> str:
    if len(pw) < 10:
        raise MFAError("Wachtwoord moet minstens 10 tekens lang zijn")
    if len(pw.encode()) > 72:
        raise MFAError("Wachtwoord mag maximaal 72 tekens lang zijn")
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=12)).decode()


def users() -> list[dict]:
    rows = db.query("SELECT username, displayname, email, disabled, created FROM mfa_users ORDER BY username")
    reg = registrations()
    for u in rows:
        u["methods"] = reg.get(u["username"], {"totp": False, "webauthn": 0})
    return rows


def active_users() -> int:
    return db.one("SELECT COUNT(*) AS n FROM mfa_users WHERE disabled=0")["n"]


def add_user(username: str, displayname: str, email: str, password: str) -> None:
    username = username.strip().lower()
    if not USER_RE.match(username):
        raise MFAError("Gebruikersnaam: 2–32 tekens, a-z, 0-9, punt, '-' of '_'")
    if not EMAIL_RE.match(email.strip()):
        raise MFAError("Ongeldig e-mailadres")
    if db.one("SELECT username FROM mfa_users WHERE username=?", (username,)):
        raise MFAError("Gebruiker bestaat al")
    db.execute("INSERT INTO mfa_users(username,displayname,email,password,disabled,created) VALUES(?,?,?,?,0,?)",
               (username, displayname.strip() or username, email.strip(), hash_pw(password), time.time()))
    db.log("info", "mfa", f"Gebruiker toegevoegd: {username}")


def update_user(username: str, displayname: str | None, email: str | None, password: str | None,
                disabled: bool | None) -> None:
    cur = db.one("SELECT * FROM mfa_users WHERE username=?", (username,))
    if not cur:
        raise MFAError("Gebruiker niet gevonden")
    if email is not None and not EMAIL_RE.match(email.strip()):
        raise MFAError("Ongeldig e-mailadres")
    if disabled and not cur["disabled"] and active_users() <= 1 and mfa_hosts():
        raise MFAError("Dit is de laatste actieve gebruiker terwijl er hosts met MFA zijn")
    db.execute("UPDATE mfa_users SET displayname=?, email=?, password=?, disabled=? WHERE username=?",
               ((displayname or cur["displayname"]).strip(), (email or cur["email"]).strip(),
                hash_pw(password) if password else cur["password"],
                int(cur["disabled"] if disabled is None else disabled), username))
    db.log("info", "mfa", f"Gebruiker bijgewerkt: {username}{' (nieuw wachtwoord)' if password else ''}")


def delete_user(username: str) -> None:
    cur = db.one("SELECT * FROM mfa_users WHERE username=?", (username,))
    if not cur:
        raise MFAError("Gebruiker niet gevonden")
    if not cur["disabled"] and active_users() <= 1 and mfa_hosts():
        raise MFAError("Dit is de laatste actieve gebruiker terwijl er hosts met MFA zijn")
    db.execute("DELETE FROM mfa_users WHERE username=?", (username,))
    try:
        reset_2fa(username)
    except MFAError:
        pass
    db.log("info", "mfa", f"Gebruiker verwijderd: {username}")


# ---------------- Authelia-database (tweede factoren) ----------------
def _authelia_db():
    p = DIR / "db.sqlite3"
    if not p.exists():
        return None
    c = sqlite3.connect(p, timeout=5)
    c.row_factory = sqlite3.Row
    return c


def _tables(c) -> set[str]:
    return {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def registrations() -> dict:
    c = _authelia_db()
    if not c:
        return {}
    out = {}
    try:
        t = _tables(c)
        if "totp_configurations" in t:
            for r in c.execute("SELECT username FROM totp_configurations"):
                out.setdefault(r["username"], {"totp": False, "webauthn": 0})["totp"] = True
        for wt in ("webauthn_credentials", "webauthn_devices"):
            if wt in t:
                for r in c.execute(f"SELECT username, COUNT(*) AS n FROM {wt} GROUP BY username"):
                    out.setdefault(r["username"], {"totp": False, "webauthn": 0})["webauthn"] += r["n"]
    finally:
        c.close()
    return out


def reset_2fa(username: str) -> str:
    c = _authelia_db()
    if not c:
        raise MFAError("Authelia heeft nog geen database (nog niet gestart)")
    removed = 0
    try:
        t = _tables(c)
        for table in ("totp_configurations", "webauthn_credentials", "webauthn_devices", "user_preferences"):
            if table in t:
                removed += c.execute(f"DELETE FROM {table} WHERE username=?", (username,)).rowcount
        c.commit()
    finally:
        c.close()
    db.log("warn", "mfa", f"Tweede factoren van {username} gewist ({removed} items)")
    return f"{removed} registratie(s) verwijderd. Bij de volgende login koppelt {username} opnieuw een app of sleutel."


# ---------------- portalen & hosts ----------------
def mfa_hosts() -> list[dict]:
    return db.query("SELECT h.*, d.name AS domain FROM hosts h JOIN domains d ON d.id=h.domain_id "
                    "WHERE h.enabled=1 AND h.mfa=1 AND (h.system IS NULL OR h.system='')")


def mfa_domains() -> list[str]:
    return sorted({h["domain"] for h in mfa_hosts()})


def portal_domains() -> list[str]:
    """Domeinen die een inlogportaal nodig hebben: MFA-hosts en SSO-apps (OIDC)."""
    return sorted(set(mfa_domains()) | set(oidc.client_domains()))


def portal_fqdn(domain: str) -> str:
    return f"{get('mfa_portal_sub')}.{domain}"


def ensure_portals() -> list[str]:
    """Per domein met MFA-hosts een portaal-host (auth.domein → Authelia); overbodige opruimen."""
    out = []
    sub = get("mfa_portal_sub")
    need = {}
    for h in mfa_hosts():
        need.setdefault(h["domain_id"], h)
    for name in oidc.client_domains():
        d = db.one("SELECT id FROM domains WHERE name=?", (name,))
        if d and d["id"] not in need:
            other = db.one("SELECT expose FROM hosts WHERE domain_id=? AND (system IS NULL OR system='') LIMIT 1",
                           (d["id"],))
            need[d["id"]] = {"domain_id": d["id"], "domain": name, "expose": (other or {}).get("expose") or "direct"}
    portals = db.query("SELECT * FROM hosts WHERE system=?", (SYSTEM_PORTAL,))
    for p in portals:
        if p["domain_id"] not in need:
            db.execute("DELETE FROM hosts WHERE id=?", (p["id"],))
            out.append(f"MFA-portaal verwijderd (domein #{p['domain_id']})")
        elif p["subdomain"] != sub:
            db.execute("UPDATE hosts SET subdomain=?, updated=? WHERE id=?", (sub, time.time(), p["id"]))
    have = {p["domain_id"] for p in portals}
    now = time.time()
    for did, first in need.items():
        if did in have:
            continue
        clash = db.one("SELECT id FROM hosts WHERE domain_id=? AND subdomain=?", (did, sub))
        if clash:
            raise MFAError(f"{sub}.{first['domain']} is al als gewone host in gebruik. "
                           "Kies een andere portaalnaam op de pagina MFA.")
        db.execute(
            "INSERT INTO hosts(subdomain,domain_id,target_scheme,target_host,target_port,follow_ip,enabled,manage_dns,"
            "expose,cf_access,mfa,system,notes,created,updated) VALUES(?,?,?,?,?,0,1,1,?,0,0,?,?,?,?)",
            (sub, did, "http", "authelia", PORTAL_PORT, first["expose"], SYSTEM_PORTAL,
             "Inlogportaal voor MFA (automatisch beheerd)", now, now))
        out.append(f"MFA-portaal aangemaakt: {sub}.{first['domain']}")
    for m in out:
        db.log("info", "mfa", m)
    return out


# ---------------- Authelia-configuratie ----------------
def _secrets() -> dict:
    DIR.mkdir(parents=True, exist_ok=True)
    f = DIR / ".secrets.json"
    if f.exists():
        s = json.loads(f.read_text())
        changed = False
    else:
        s = {"jwt": secrets.token_urlsafe(64), "session": secrets.token_urlsafe(64),
             "storage": secrets.token_urlsafe(64)}
        changed = True
    if oidc.client_domains() and not (s.get("oidc_hmac") and s.get("oidc_key")):
        s = oidc.secrets_extra(s)          # OIDC-sleutels pas aanmaken zodra de eerste SSO-app er is
        changed = True
    if changed:
        f.write_text(json.dumps(s))
        os.chmod(f, 0o600)
    return s


def _smtp_block() -> dict | None:
    host = get("smtp_host")
    if not host:
        return None
    sec = get("smtp_security")
    scheme = {"starttls": "submission", "tls": "submissions", "none": "smtp"}[sec]
    block = {"address": f"{scheme}://{host}:{get('smtp_port')}", "timeout": "10s",
             "subject": "[Homelab Proxy] {title}", "disable_html_emails": False}
    if get("smtp_user"):
        block["username"] = get("smtp_user")
        block["password"] = get("smtp_pass")
    if get("smtp_sender"):
        block["sender"] = get("smtp_sender")
    elif "@" in get("smtp_user"):
        block["sender"] = f"Homelab Proxy <{get('smtp_user')}>"
    if get("smtp_identifier"):
        block["identifier"] = get("smtp_identifier")
    if sec == "none":
        block["disable_require_tls"] = True
    return block


def build_config() -> dict | None:
    """None = (nog) niet nodig: geen actieve gebruiker of geen host met MFA."""
    doms = portal_domains()
    if not doms or not active_users():
        return None
    s = _secrets()
    cfg = {
        "theme": "dark",
        "default_2fa_method": "totp",
        "server": {"address": f"tcp://0.0.0.0:{PORTAL_PORT}/",
                   "endpoints": {"authz": {"forward-auth": {"implementation": "ForwardAuth"}}}},
        "log": {"level": "info", "format": "json", "file_path": f"{CONTAINER_DIR}/authelia.log",
                "keep_stdout": True},
        "totp": {"issuer": "Homelab Proxy", "period": 30, "skew": 1},
        "webauthn": {"disable": False, "enable_passkey_login": True, "display_name": "Homelab Proxy",
                     "attestation_conveyance_preference": "indirect", "timeout": "60s"},
        "identity_validation": {"reset_password": {"jwt_secret": s["jwt"]},
                                "elevated_session": {"code_lifespan": f"{get('code_lifespan_m')}m",
                                                     "elevation_lifespan": "10m"}},
        "authentication_backend": {
            "password_reset": {"disable": True},
            "file": {"path": f"{CONTAINER_DIR}/users_database.yml", "watch": True,
                     "search": {"email": True, "case_insensitive": True}},
        },
        "access_control": {
            "default_policy": "deny",
            "rules": [{"domain": [d, f"*.{d}"], "policy": "two_factor"} for d in doms],
        },
        "session": {
            "secret": s["session"],
            "name": "homelab_proxy_session",
            "same_site": "lax",
            "expiration": f"{get('sess_expiration_h')}h",
            "inactivity": f"{get('sess_inactivity_m')}m",
            "remember_me": f"{get('sess_remember_d')}d" if int(get("sess_remember_d")) > 0 else "-1",
            "cookies": [{"domain": d, "authelia_url": f"https://{portal_fqdn(d)}"} for d in doms],
        },
        "regulation": {"modes": ["user", "ip"], "max_retries": int(get("reg_max_retries")),
                       "find_time": f"{get('reg_find_m')}m", "ban_time": f"{get('reg_ban_m')}m"},
        "storage": {"encryption_key": s["storage"], "local": {"path": f"{CONTAINER_DIR}/db.sqlite3"}},
        "notifier": {"disable_startup_check": True},
    }
    idp = oidc.config_block(s)
    if idp:
        cfg["identity_providers"] = idp
    smtp = _smtp_block()
    if smtp:
        cfg["notifier"]["smtp"] = smtp
    else:
        cfg["notifier"]["filesystem"] = {"filename": f"{CONTAINER_DIR}/notification.txt"}
    return cfg


def _atomic(path: Path, text: str, mode: int = 0o600) -> bool:
    """Schrijft alleen als de inhoud verandert. Geeft True terug bij een wijziging."""
    if path.exists() and path.read_text() == text:
        return False
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    return True


def write() -> dict:
    """Schrijft users_database.yml en configuration.yml; herstart Authelia als de config verandert."""
    DIR.mkdir(parents=True, exist_ok=True)
    header = "# AUTOMATISCH GEGENEREERD door het Homelab Proxy-dashboard — niet met de hand bewerken.\n"
    users_doc = {"users": {
        u["username"]: {"disabled": bool(u["disabled"]), "displayname": u["displayname"],
                        "password": u["password"], "email": u["email"], "groups": ["admins"]}
        for u in db.query("SELECT * FROM mfa_users ORDER BY username")}}
    users_changed = _atomic(DIR / "users_database.yml", header + yaml.safe_dump(users_doc, sort_keys=False))
    cfg = build_config()
    cfg_path = DIR / "configuration.yml"
    if cfg is None:
        if cfg_path.exists():
            cfg_path.unlink()
            _restart("uitgeschakeld")
        return {"active": False, "users_changed": users_changed, "restarted": False}
    text = header + yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True)
    changed = _atomic(cfg_path, text)
    if changed:
        _restart(hashlib.sha1(text.encode()).hexdigest()[:12])
        db.log("info", "mfa", "Authelia-configuratie bijgewerkt, Authelia herstart")
    return {"active": True, "users_changed": users_changed, "restarted": changed}


def _restart(token: str) -> None:
    (DIR / ".restart").write_text(f"{token} {time.time()}\n")


# ---------------- status / meldingen / testmail ----------------
async def health() -> dict:
    if not (DIR / "configuration.yml").exists():
        return {"state": "inactive", "detail": "Nog niet actief: voeg een gebruiker toe en zet MFA aan bij een host"}
    try:
        async with httpx.AsyncClient(timeout=3, trust_env=False) as c:
            r = await c.get(f"{INTERNAL}/api/health")
        if r.status_code == 200:
            return {"state": "ok", "detail": "Authelia draait"}
        return {"state": "error", "detail": f"Authelia antwoordt met {r.status_code}"}
    except httpx.HTTPError as e:
        return {"state": "error", "detail": f"Authelia niet bereikbaar ({type(e).__name__}). "
                                            "Kijk in: docker compose logs authelia"}


def notifications(max_chars: int = 6000) -> str:
    p = DIR / "notification.txt"
    if not p.exists():
        return ""
    return p.read_text(errors="replace")[-max_chars:]


def send_mail(to: str, subject: str, body: str) -> None:
    """Mail versturen via de SMTP-instellingen van het dashboard (dezelfde als Authelia gebruikt)."""
    host = get("smtp_host")
    if not host:
        raise MFAError("Vul eerst een SMTP-server in (MFA-login → Instellingen) en sla op")
    port, sec = int(get("smtp_port")), get("smtp_security")
    sender = get("smtp_sender") or (get("smtp_user") if "@" in get("smtp_user") else "")
    if not sender:
        raise MFAError("Vul een afzender in")
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, to.strip(), subject
    msg.set_content(body)
    ctx = ssl.create_default_context()
    try:
        if sec == "tls":
            s = smtplib.SMTP_SSL(host, port, timeout=15, context=ctx)
        else:
            s = smtplib.SMTP(host, port, timeout=15)
        with s:
            if get("smtp_identifier"):
                s.ehlo(get("smtp_identifier"))
            if sec == "starttls":
                s.starttls(context=ctx)
            if get("smtp_user"):
                s.login(get("smtp_user"), get("smtp_pass"))
            s.send_message(msg)
    except (smtplib.SMTPException, OSError, ssl.SSLError) as e:
        raise MFAError(f"Versturen mislukt: {e}") from None


def send_test(to: str) -> str:
    if not EMAIL_RE.match(to.strip()):
        raise MFAError("Ongeldig e-mailadres")
    send_mail(to, "[Homelab Proxy] Testmail",
              "Dit is een testmail van het Homelab Proxy-dashboard.\n"
              "Komt deze aan, dan kan Authelia ook bevestigingscodes versturen.")
    db.log("info", "mfa", f"Testmail verstuurd naar {to.strip()}")
    return f"Testmail verstuurd naar {to.strip()}"
