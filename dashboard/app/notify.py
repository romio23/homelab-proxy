"""Meldingen: een bericht (mail, ntfy, Telegram of webhook) als er iets misgaat.

Het dashboard kijkt elke minuut naar de bekende storingen. Een storing wordt pas gemeld als hij een paar
controles achter elkaar blijft staan, en daarna niet vaker dan één keer per cooldown."""
import asyncio
import json
import re
import time
from collections import deque

import httpx

from . import authelia, db

EVENTS = {
    "host_down": "Een host is onbereikbaar (en weer bereikbaar)",
    "service_down": "Traefik, Authelia, de gate of CrowdSec ligt eruit",
    "cert_expiry": "Een certificaat verloopt binnenkort (14, 7 en 3 dagen van tevoren)",
    "block_spike": "Veel geblokkeerde verzoeken in korte tijd",
    "update": "Er is een nieuwe versie beschikbaar",
    "images": "Er is een nieuwere versie van een container (Traefik, Authelia, CrowdSec, cloudflared)",
    "backup_failed": "Een back-up is mislukt",
}
CHANNELS = ("email", "ntfy", "telegram", "prowl", "webhook")
SECRET_FIELDS = {"ntfy": "token", "telegram": "token", "prowl": "apikey"}
DEFAULT = {
    "events": {k: True for k in EVENTS},
    "spike_threshold": 300,
    "email": {"enabled": False, "to": ""},
    "ntfy": {"enabled": False, "url": "https://ntfy.sh", "topic": "", "token": ""},
    "telegram": {"enabled": False, "token": "", "chat_id": ""},
    "prowl": {"enabled": False, "apikey": ""},
    "webhook": {"enabled": False, "url": ""},
}
FAILS_NEEDED = 3                      # opeenvolgende controles (±3 minuten) voor we iets melden
_state = {"down": {}, "notified": set(), "svc": {}, "last": {}, "blocks": deque(maxlen=12), "sent": []}


class NotifyError(Exception):
    pass


# ---------------- instellingen ----------------
def _merge(base, over):
    out = json.loads(json.dumps(base))
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k].update(v)
        else:
            out[k] = v
    return out


def load() -> dict:
    try:
        saved = json.loads(db.get_setting("notify_cfg", "") or "{}")
    except ValueError:
        saved = {}
    return _merge(DEFAULT, saved)


def public() -> dict:
    cfg = load()
    for ch, f in SECRET_FIELDS.items():
        cfg[ch][f + "_set"] = bool(cfg[ch].pop(f, ""))
    cfg["event_labels"] = EVENTS
    cfg["smtp_ready"] = bool(authelia.get("smtp_host"))
    cfg["recent"] = _state["sent"][-15:][::-1]
    return cfg


def save(data: dict) -> None:
    cur = load()
    new = json.loads(json.dumps(cur))
    if "events" in data:
        new["events"] = {k: bool((data["events"] or {}).get(k, False)) for k in EVENTS}
    if "spike_threshold" in data:
        try:
            new["spike_threshold"] = max(10, min(100000, int(data["spike_threshold"])))
        except (TypeError, ValueError):
            raise NotifyError("Drempel moet een getal zijn") from None
    for ch in CHANNELS:
        src = data.get(ch)
        if not isinstance(src, dict):
            continue
        for k in DEFAULT[ch]:
            if k not in src:
                continue
            v = src[k]
            if k == "enabled":
                new[ch][k] = bool(v)
            elif isinstance(v, str):
                v = v.strip()
                if k == SECRET_FIELDS.get(ch) and not v:
                    continue                       # leeg = bestaand geheim behouden
                new[ch][k] = v
    if data.get("clear_secrets"):
        for ch in data["clear_secrets"]:
            if ch in SECRET_FIELDS:
                new[ch][SECRET_FIELDS[ch]] = ""
    if new["webhook"]["enabled"] and not new["webhook"]["url"].startswith(("http://", "https://")):
        raise NotifyError("Webhook-URL moet met http:// of https:// beginnen")
    if new["ntfy"]["enabled"] and not (new["ntfy"]["url"].startswith(("http://", "https://")) and new["ntfy"]["topic"]):
        raise NotifyError("ntfy: vul een server-URL (https://…) en een onderwerp in")
    if new["telegram"]["enabled"] and not (new["telegram"]["token"] and new["telegram"]["chat_id"]):
        raise NotifyError("Telegram: vul een bot-token en chat-ID in")
    if new["prowl"]["enabled"] and not re.fullmatch(r"[0-9a-fA-F]{40}", new["prowl"]["apikey"]):
        raise NotifyError("Prowl: de API-key bestaat uit 40 tekens (hex), te maken op prowlapp.com → API Keys")
    if new["email"]["enabled"] and "@" not in new["email"]["to"]:
        raise NotifyError("Mail: vul een geldig e-mailadres in")
    db.set_setting("notify_cfg", json.dumps(new))


# ---------------- versturen ----------------
async def _send_one(ch: str, cfg: dict, title: str, body: str, level: str, event: str):
    c = cfg[ch]
    if ch == "email":
        await asyncio.to_thread(authelia.send_mail, c["to"], f"[Homelab Proxy] {title}", body)
        return
    async with httpx.AsyncClient(timeout=15, trust_env=False) as http:
        if ch == "ntfy":
            headers = {"Authorization": f"Bearer {c['token']}"} if c.get("token") else {}
            r = await http.post(c["url"].rstrip("/"), headers=headers, json={
                "topic": c["topic"], "title": f"Homelab Proxy: {title}", "message": body,
                "priority": 4 if level == "bad" else 3, "tags": ["rotating_light" if level == "bad" else "information_source"]})
        elif ch == "telegram":
            r = await http.post(f"https://api.telegram.org/bot{c['token']}/sendMessage",
                                json={"chat_id": c["chat_id"], "text": f"{title}\n\n{body}"})
        elif ch == "prowl":
            r = await http.post("https://api.prowlapp.com/publicapi/add", data={
                "apikey": c["apikey"], "application": "Homelab Proxy", "event": title[:1024],
                "description": body[:10000], "priority": 1 if level == "bad" else 0})
        else:
            r = await http.post(c["url"], json={"source": "homelab-proxy", "event": event, "level": level,
                                                "title": title, "message": body, "time": time.time()})
    if r.status_code >= 300:
        raise NotifyError(f"{ch}: antwoord {r.status_code} {r.text[:120]}")


async def send(title: str, body: str, event: str = "test", level: str = "info", only: str | None = None) -> list[str]:
    """Verstuur naar alle ingeschakelde kanalen (of alleen `only`). Geeft per kanaal een resultaatregel."""
    cfg = load()
    out = []
    for ch in ([only] if only else CHANNELS):
        if not only and not cfg[ch]["enabled"]:
            continue
        try:
            await _send_one(ch, cfg, title, body, level, event)
            out.append(f"{ch}: verstuurd")
        except (NotifyError, httpx.HTTPError, authelia.MFAError, OSError) as e:
            out.append(f"{ch}: mislukt ({e})")
            db.log("warn", "meldingen", f"{ch}: {e}")
    return out


async def notify(event: str, title: str, body: str, key: str | None = None, cooldown: int = 3600,
                 level: str = "bad") -> None:
    cfg = load()
    if not cfg["events"].get(event, True):
        return
    key = key or event
    now = time.time()
    if now - _state["last"].get(key, 0) < cooldown:
        return
    if not any(cfg[ch]["enabled"] for ch in CHANNELS):
        return
    _state["last"][key] = now
    res = await send(title, body, event, level)
    _state["sent"].append({"time": now, "event": event, "title": title, "result": res})
    del _state["sent"][:-50]
    db.log("info", "meldingen", f"{title} → {', '.join(res) or 'geen kanaal'}")


# ---------------- controles ----------------
def _host_name(h: dict) -> str:
    from .traefik_cfg import fqdn
    return fqdn(h["subdomain"], h["domain"])


async def check_hosts():
    from . import worker
    rows = db.query("SELECT h.id, h.subdomain, d.name AS domain FROM hosts h JOIN domains d ON d.id=h.domain_id "
                    "WHERE h.enabled=1")
    health = worker.state["health"]
    seen = set()
    for h in rows:
        seen.add(h["id"])
        st = health.get(h["id"])
        if not st:
            continue
        name = _host_name(h)
        if st["up"]:
            _state["down"][h["id"]] = 0
            if h["id"] in _state["notified"]:
                _state["notified"].discard(h["id"])
                await notify("host_down", f"{name} is weer bereikbaar", f"{name} antwoordt weer.",
                             key=f"up:{h['id']}", cooldown=0, level="info")
        else:
            n = _state["down"].get(h["id"], 0) + 1
            _state["down"][h["id"]] = n
            if n >= FAILS_NEEDED and h["id"] not in _state["notified"]:
                _state["notified"].add(h["id"])
                await notify("host_down", f"{name} is onbereikbaar",
                             f"{name} antwoordt al enkele minuten niet. Controleer of de app draait en of het IP "
                             "en de poort kloppen.", key=f"down:{h['id']}", cooldown=0)
    for hid in list(_state["down"]):
        if hid not in seen:
            _state["down"].pop(hid, None)
            _state["notified"].discard(hid)


async def _service(name: str, ok: bool, detail: str):
    st = _state["svc"]
    if ok:
        if st.get(name, 0) >= FAILS_NEEDED:
            await notify("service_down", f"{name} werkt weer", f"{name} reageert weer.", key=f"svcup:{name}",
                         cooldown=0, level="info")
        st[name] = 0
        return
    st[name] = st.get(name, 0) + 1
    if st[name] == FAILS_NEEDED:
        await notify("service_down", f"{name} ligt eruit", detail, key=f"svc:{name}", cooldown=0)


async def check_services():
    from . import security, worker
    if worker.state["traefik_up"] is not None:
        await _service("Traefik", bool(worker.state["traefik_up"]),
                       "Traefik reageert niet. Kijk met: docker compose logs traefik")
    a = await authelia.health()
    if a["state"] != "inactive":
        await _service("Authelia", a["state"] == "ok", a["detail"])
    g = await security.gate_status()
    if security.get("sec_enabled") == "1":
        await _service("Gate", bool(g.get("up")), "De gate (beveiligingscontrole) reageert niet. "
                       "Zonder gate worden verzoeken niet gecontroleerd. Kijk met: docker compose logs gate")
    cs = (g.get("crowdsec") or {}) if g.get("up") else {}
    if g.get("up") and g.get("enabled") and cs.get("key_set"):
        await _service("CrowdSec", not cs.get("error"), f"CrowdSec-koppeling: {cs.get('error')}")


async def check_certs():
    from . import certs
    info = certs.list_certs()
    for c in info.get("certs", []):
        d = c.get("days_left")
        if d is None:
            continue
        for level in (3, 7, 14):
            if d < level:
                await notify("cert_expiry", f"Certificaat {c['main']} verloopt over {d} dagen",
                             f"Het certificaat voor {c['main']} verloopt over {d} dagen. Traefik vernieuwt het normaal "
                             "zelf; gebeurt dat niet, kijk dan met: docker compose logs traefik",
                             key=f"cert:{c['main']}:{level}", cooldown=7 * 86400)
                break


async def check_blocks():
    from . import security
    g = await security.gate_status()
    if not g.get("up"):
        return
    total = sum(v for k, v in (g.get("counts") or {}).items() if k not in ("toegestaan", "docker-ip"))
    now = time.time()
    dq = _state["blocks"]
    if dq and total < dq[-1][1]:
        dq.clear()                                 # gate is herstart: teller begint opnieuw
    dq.append((now, total))
    old = next((x for x in dq if now - x[0] <= 660), dq[0])
    delta = total - old[1]
    thr = int(load().get("spike_threshold", 300))
    if delta >= thr and now - old[0] >= 120:
        await notify("block_spike", f"{delta} verzoeken geblokkeerd in {int((now - old[0]) / 60)} minuten",
                     "Er is een piek aan geblokkeerde verzoeken (scan of aanval). De gate blokkeert ze; kijk bij "
                     "Beveiliging → Recent geblokkeerd voor de details.", key="spike", cooldown=3600)


async def check_all():
    for fn in (check_hosts, check_services, check_certs, check_blocks):
        try:
            await fn()
        except Exception as e:  # noqa: BLE001
            db.log("error", "meldingen", f"{fn.__name__}: {e}")
