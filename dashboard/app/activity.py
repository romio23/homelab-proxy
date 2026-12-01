"""Inlogactiviteit uit Authelia: database (pogingen, codes, blokkades) + JSON-log (redenen van fouten)."""
import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone

from . import authelia

LOG_MAX = 5 * 1024 * 1024        # authelia.log groter dan dit wordt ingekort
LOG_KEEP = 1 * 1024 * 1024       # zoveel van het einde gaat naar authelia.log.1
READ_TAIL = 2 * 1024 * 1024      # hoeveel van het einde van de log we lezen

AUTH_TYPES = {"1FA": "wachtwoord", "TOTP": "code uit app", "WebAuthn": "passkey/sleutel", "Duo": "Duo-push"}
_FRAC = re.compile(r"(\.\d{1,6})\d*")


def parse_time(v) -> datetime | None:
    """Authelia gebruikt verschillende notaties; tijden zonder zone zijn UTC."""
    if v is None:
        return None
    s = str(v).strip().replace(" ", "T", 1)
    s = _FRAC.sub(r"\1", s)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _iso(d: datetime | None) -> str | None:
    return d.astimezone(timezone.utc).isoformat() if d else None


def _db():
    p = authelia.DIR / "db.sqlite3"
    if not p.exists():
        return None
    c = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
    c.row_factory = sqlite3.Row
    return c


# ---------------- log ----------------
def rotate_log() -> None:
    p = authelia.DIR / "authelia.log"
    try:
        if not p.exists() or p.stat().st_size <= LOG_MAX:
            return
        with open(p, "rb") as f:
            f.seek(-LOG_KEEP, 2)
            tail = f.read()
        tail = tail[tail.find(b"\n") + 1:]
        (authelia.DIR / "authelia.log.1").write_bytes(tail)
        with open(p, "r+b") as f:       # Authelia schrijft met O_APPEND: inkorten is veilig
            f.truncate(0)
    except OSError:
        pass


def _log_lines() -> list[dict]:
    out = []
    for name in ("authelia.log.1", "authelia.log"):
        p = authelia.DIR / name
        if not p.exists():
            continue
        with open(p, "rb") as f:
            size = f.seek(0, 2)
            f.seek(max(0, size - READ_TAIL))
            data = f.read()
        if size > READ_TAIL:
            data = data[data.find(b"\n") + 1:]
        for line in data.splitlines():
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if isinstance(d, dict):
                out.append(d)
    return out


USER_IN_MSG = re.compile(r"for user '([^']+)'|by user '([^']+)'")


def _classify(d: dict) -> dict | None:
    """Zet een logregel om naar een leesbare gebeurtenis, of None als hij niet interessant is."""
    level, msg, err = d.get("level"), d.get("msg", ""), d.get("error", "") or ""
    if level not in ("warning", "error", "fatal", "panic"):
        return None
    m = USER_IN_MSG.search(msg)
    user = (m.group(1) or m.group(2)) if m else d.get("username")
    ev = {"time": _iso(parse_time(d.get("time"))), "user": user, "ip": d.get("remote_ip"), "source": "log",
          "ok": False, "detail": err or None}
    low, elow = msg.lower(), err.lower()
    if "unsuccessful" in low and "authentication attempt" in low:
        return None                     # staat al in de database (met meer context)
    m_unknown = re.search(r"username input '([^']*)'", msg)
    if m_unknown and "getting details" in low:
        ev.update(kind="login", user=None, title=f"Onbekende gebruikersnaam: '{m_unknown.group(1)}'",
                  detail="Deze gebruiker bestaat niet (typefout, of iemand probeert namen te raden)")
        return ev
    if "notification" in low or "notifier" in elow or "smtp" in elow:
        ev.update(kind="mail", title="Mail met code kon niet verstuurd worden")
    elif "one-time code" in low and "expired" in elow:
        ev.update(kind="code", title="Ingevoerde code was verlopen")
    elif "one-time code" in low and ("didn't match" in elow or "not match" in elow):
        ev.update(kind="code", title="Ingevoerde code klopt niet (of is al vervangen door een nieuwere)")
    elif "one-time code" in low and ("consumed" in elow or "revoked" in elow):
        ev.update(kind="code", title="Ingevoerde code is al gebruikt of ingetrokken")
    elif "one-time code" in low:
        ev.update(kind="code", title="Probleem met bevestigingscode", detail=(err or msg))
    elif "rate limit" in low:
        wait = d.get("delay")
        what = {"/api/user/session/elevation": "codes invoeren/aanvragen", "/api/firstfactor": "inloggen met wachtwoord",
                "/api/secondfactor/totp": "codes uit de app invoeren"}.get(d.get("path", ""), d.get("path", "verzoeken"))
        ev.update(kind="limit", title=f"Te veel pogingen kort na elkaar ({what})",
                  detail=f"Authelia blokkeert dit tijdelijk; opnieuw proberen over ±{max(1, round(float(wait) / 60))} min"
                  if isinstance(wait, (int, float)) else "Authelia blokkeert dit tijdelijk")
    elif "clock" in low:
        ev.update(kind="system", title="Klok", detail=(f"{msg}: {err}" if err else msg), ok=None)
    elif "totp" in low or "webauthn" in low or "second factor" in low:
        ev.update(kind="2fa", title="Probleem met tweede factor", detail=(f"{msg}: {err}" if err else msg))
    else:
        ev.update(kind="system", title=msg[:160], detail=err or None, ok=None if level == "warning" else False)
    return ev


# ---------------- database ----------------
def _logins(c, since: datetime) -> list[dict]:
    out = []
    for r in c.execute("SELECT time, successful, banned, username, auth_type, remote_ip FROM authentication_logs "
                       "ORDER BY id DESC LIMIT 1000"):
        t = parse_time(r["time"])
        if t and t < since:
            break
        kind = "login" if r["auth_type"] == "1FA" else "2fa"
        what = AUTH_TYPES.get(r["auth_type"], r["auth_type"])
        if r["banned"]:
            title, ok = f"Geweigerd ({what}): gebruiker of IP is geblokkeerd", False
        elif r["successful"]:
            title, ok = f"Ingelogd: {what} goed", True
        else:
            title, ok = f"Mislukt: {what} onjuist", False
        out.append({"time": _iso(t), "user": r["username"], "ip": r["remote_ip"], "kind": kind,
                    "ok": ok, "title": title, "detail": None, "source": "db"})
    return out


def _codes(c, since: datetime, now: datetime) -> list[dict]:
    out = []
    for r in c.execute("SELECT username, intent, issued, issued_ip, expires, consumed, revoked FROM one_time_code "
                       "ORDER BY id DESC LIMIT 500"):
        issued, expires = parse_time(r["issued"]), parse_time(r["expires"])
        if issued and issued < since:
            break
        consumed, revoked = parse_time(r["consumed"]), parse_time(r["revoked"])
        mins = round((expires - issued).total_seconds() / 60) if issued and expires else None
        if consumed:
            status, ok = f"gebruikt na {_dur(consumed - issued)}", True
        elif revoked:
            status, ok = "ingetrokken", None
        elif expires and expires < now:
            status, ok = "verlopen zonder gebruikt te zijn", False
        else:
            status, ok = f"nog geldig tot {_hm(expires)}", None
        out.append({"time": _iso(issued), "user": r["username"], "ip": r["issued_ip"], "kind": "code",
                    "ok": ok, "title": f"Bevestigingscode aangemaakt ({mins} min geldig)",
                    "detail": status, "source": "db", "_issued": issued})
    return out


def _dur(td: timedelta) -> str:
    s = int(td.total_seconds())
    return f"{s} s" if s < 60 else f"{s // 60} min {s % 60:02d} s"


def _hm(d: datetime | None) -> str:
    return d.astimezone().strftime("%H:%M") if d else "?"


def bans() -> list[dict]:
    c = _db()
    if not c:
        return []
    now = datetime.now(timezone.utc)
    out = []
    try:
        for table, col, kind in (("banned_user", "username", "user"), ("banned_ip", "ip", "ip")):
            for r in c.execute(f"SELECT id, time, expires, expired, revoked, {col} AS value, source, reason "
                               f"FROM {table} ORDER BY id DESC LIMIT 100"):
                exp = parse_time(r["expires"])
                active = not r["revoked"] and not r["expired"] and (exp is None or exp > now)
                out.append({"kind": kind, "value": r["value"], "since": _iso(parse_time(r["time"])),
                            "until": _iso(exp), "active": active, "revoked": bool(r["revoked"]),
                            "reason": r["reason"], "permanent": exp is None})
    except sqlite3.Error:
        return []
    finally:
        c.close()
    return out


def unban(kind: str, value: str) -> int:
    table, col = {"user": ("banned_user", "username"), "ip": ("banned_ip", "ip")}[kind]
    p = authelia.DIR / "db.sqlite3"
    if not p.exists():
        raise authelia.MFAError("Authelia heeft nog geen database")
    c = sqlite3.connect(p, timeout=5)
    try:
        # Zoals Authelia zelf doet: 'expired' = nu, zodat het tellen van mislukte pogingen opnieuw begint
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f+00:00")
        n = c.execute(f"UPDATE {table} SET expired=?, revoked=1 WHERE {col}=? AND revoked=0", (now, value)).rowcount
        c.commit()
    finally:
        c.close()
    return n


# ---------------- samenvoegen ----------------
def timeline(hours: int = 72, user: str | None = None, problems_only: bool = False, limit: int = 300) -> dict:
    rotate_log()
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    events: list[dict] = []
    c = _db()
    if c:
        try:
            events += _logins(c, since)
            events += _codes(c, since, now)
        except sqlite3.Error:
            pass
        finally:
            c.close()
    log_events = [e for e in (_classify(d) for d in _log_lines()) if e]
    log_events = [e for e in log_events if e["time"] and parse_time(e["time"]) >= since]

    # Code aangemaakt + mail mislukt binnen een paar seconden = deze code is nooit aangekomen
    mail_errors = [e for e in log_events if e["kind"] == "mail"]
    for ev in events:
        if ev["kind"] != "code":
            continue
        for me in mail_errors:
            dt = (parse_time(me["time"]) - ev["_issued"]).total_seconds()
            if -2 <= dt <= 30 and (not me["user"] or me["user"] == ev["user"]):
                ev.update(ok=False, detail=f"niet aangekomen: mail mislukt — {me['detail'] or ''}".strip(" —"))
                me["_linked"] = True
                break
    events += [e for e in log_events if not e.get("_linked")]
    for e in events:
        e.pop("_issued", None)
        e.pop("_linked", None)

    # Status van de mail: laatste fout nieuwer dan laatste code die wél verstuurd is?
    codes_ok = [e["time"] for e in events if e["kind"] == "code" and not (e["detail"] or "").startswith("niet aangekomen")]
    last_mail_err = max((e for e in mail_errors), key=lambda e: e["time"], default=None)
    mail_problem = None
    if last_mail_err and (not codes_ok or last_mail_err["time"] > max(codes_ok)):
        mail_problem = {"time": last_mail_err["time"], "error": last_mail_err["detail"]}

    users = sorted({e["user"] for e in events if e.get("user")})
    problems_24h = sum(1 for e in events if e["ok"] is False and e["time"]
                       and parse_time(e["time"]) > now - timedelta(hours=24))
    if user:
        events = [e for e in events if e.get("user") == user]
    if problems_only:
        events = [e for e in events if e["ok"] is False]
    events.sort(key=lambda e: e["time"] or "", reverse=True)
    return {"events": events[:limit], "users": users, "mail_problem": mail_problem, "bans": bans(),
            "problems_24h": problems_24h, "hours": hours, "log_present": (authelia.DIR / "authelia.log").exists()}
