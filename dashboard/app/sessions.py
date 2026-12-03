"""Inlogsessies van het dashboard: server-side en in te trekken, plus een rem op het raden van het wachtwoord.

De cookie bevat alleen een willekeurig sessie-ID; of dat ID nog geldt, beslist de server. Uitloggen trekt het ID
dus echt in (een gekopieerde cookie werkt daarna niet meer), en een herstart van het dashboard logt niemand uit.
Alleen een hash van het ID wordt bewaard."""
import hashlib
import json
import secrets
import threading
import time

from . import db

SESSION_MAX = 12 * 3600              # zelfde als de levensduur van de cookie
MAX_SESSIONS = 50
KEY = "dashboard_sessions"
_lock = threading.Lock()


def _h(sid: str) -> str:
    return hashlib.sha256(sid.encode()).hexdigest()


def _load() -> dict:
    try:
        d = json.loads(db.get_setting(KEY, "") or "{}")
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}


def _save(d: dict) -> None:
    db.set_setting(KEY, json.dumps(d))


def create() -> str:
    sid = secrets.token_urlsafe(32)
    now = time.time()
    with _lock:
        d = {k: v for k, v in _load().items() if v > now}
        for k in sorted(d, key=d.get)[:max(0, len(d) - MAX_SESSIONS + 1)]:
            d.pop(k)                  # oudste eruit als er te veel zijn
        d[_h(sid)] = now + SESSION_MAX
        _save(d)
    return sid


def valid(sid) -> bool:
    if not sid or not isinstance(sid, str):
        return False
    with _lock:
        exp = _load().get(_h(sid))
    return bool(exp and exp > time.time())


def revoke(sid) -> None:
    if not sid or not isinstance(sid, str):
        return
    with _lock:
        d = _load()
        if d.pop(_h(sid), None) is not None:
            _save(d)


def revoke_all() -> None:
    with _lock:
        _save({})


# ---------------- rem op inlogpogingen ----------------
WINDOW = 15 * 60
MAX_PER_IP = 5                        # pogingen per IP per venster
MAX_TOTAL = 30                        # pogingen van alle IP's samen per venster
_attempts: dict = {}


def _recent(ip: str, now: float) -> list:
    return [t for t in _attempts.get(ip, []) if now - t < WINDOW]


def begin_attempt(ip: str) -> float:
    """Telt een poging meteen mee (dus ook gelijktijdige pogingen). Geeft 0 als het mag, anders de wachttijd in
    seconden. Een geslaagde login haalt de poging weer weg met succeeded()."""
    now = time.time()
    with _lock:
        for k in [k for k in _attempts if not _recent(k, now)]:
            _attempts.pop(k, None)
        mine = _recent(ip, now)
        total = sum(len(v) for v in _attempts.values())
        if len(mine) >= MAX_PER_IP:
            return max(1.0, WINDOW - (now - mine[0]))
        if total >= MAX_TOTAL:
            oldest = min(t for v in _attempts.values() for t in v)
            return max(1.0, WINDOW - (now - oldest))
        mine.append(now)
        _attempts[ip] = mine
    return 0.0


def succeeded(ip: str) -> None:
    with _lock:
        _attempts.pop(ip, None)


def reset() -> None:
    with _lock:
        _attempts.clear()
