"""Update-melding en updaten met één knop.

De dashboard-container kan zichzelf niet vervangen. Daarom zet hij een verzoekbestand klaar in data/; een kleine
systemd-eenheid in de LXC (scripts/install-updater.sh) ziet dat en draait scripts/self-update.sh als root.
De voortgang schrijft dat script naar data/update-status.json."""
import json
import os
import re
import time

import httpx

from . import config, db
from .version import __version__

REPO = os.environ.get("GITHUB_REPO", "romio23/homelab-proxy").strip() or "romio23/homelab-proxy"
BRANCH = os.environ.get("GITHUB_BRANCH", "main").strip() or "main"
TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()          # alleen voor een privé-repo
REQUEST = config.DATA_DIR / "update-request"
STATUS = config.DATA_DIR / "update-status.json"
HELPER_ALIVE = config.DATA_DIR / "updater-installed"      # door install-updater.sh gezet
_ver_re = re.compile(r'__version__\s*=\s*"([0-9]+(?:\.[0-9]+)*)"')
state = {"latest": None, "checked": None, "error": None}


class UpdateError(Exception):
    pass


def _tuple(v: str) -> tuple:
    return tuple(int(x) for x in v.split("."))


def newer(a: str, b: str) -> bool:
    try:
        return _tuple(a) > _tuple(b)
    except (ValueError, AttributeError):
        return False


async def check() -> dict:
    url = f"https://raw.githubusercontent.com/{REPO}/{BRANCH}/dashboard/app/version.py"
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=True, trust_env=False) as c:
            headers = {"Cache-Control": "no-cache"}
            if TOKEN:
                headers["Authorization"] = f"Bearer {TOKEN}"
            # Unieke query: raw.githubusercontent.com bewaart een bestand ±5 minuten in de cache
            r = await c.get(url, params={"x": int(time.time())}, headers=headers)
        if r.status_code == 404 and not TOKEN:
            raise ValueError("repo niet gevonden of privé (zet GITHUB_TOKEN in .env)")
        r.raise_for_status()
        m = _ver_re.search(r.text)
        if not m:
            raise ValueError("versienummer niet gevonden")
        state["latest"], state["error"] = m.group(1), None
    except (httpx.HTTPError, ValueError) as e:
        state["error"] = f"Controleren mislukt: {e}"
    state["checked"] = time.time()
    if state["latest"]:
        db.set_setting("latest_version", state["latest"])
    return info()


def info() -> dict:
    latest = state["latest"] or db.get_setting("latest_version")
    return {"current": __version__, "latest": latest, "available": bool(latest and newer(latest, __version__)),
            "checked": state["checked"], "error": state["error"], "repo": REPO, "branch": BRANCH,
            "helper": HELPER_ALIVE.exists(), "status": status()}


def status() -> dict | None:
    try:
        st = json.loads(STATUS.read_text())
    except (OSError, ValueError):
        return None
    # Een 'running' die al lang niets meer meldt is vastgelopen
    if st.get("state") == "running" and time.time() - st.get("updated", 0) > 1800:
        st["state"], st["message"] = "error", "Geen voortgang meer gemeld; de update lijkt vastgelopen"
    return st


def request(action: str = "update", arg: str = "") -> None:
    """Zet een verzoek klaar voor het hulpscript. Alleen vaste, gecontroleerde waarden."""
    if not HELPER_ALIVE.exists():
        raise UpdateError("De update-helper is nog niet geïnstalleerd. Werk één keer bij met het commando op de "
                          "Proxmox-node; daarna werkt de knop. Zie Systeem → Updates.")
    st = status()
    if st and st.get("state") == "running":
        raise UpdateError("Er loopt al een update of herstelactie")
    if REQUEST.exists():
        raise UpdateError("Er staat al een verzoek klaar")
    if action not in ("update", "restore", "containers", "images"):
        raise UpdateError("Onbekende actie")
    if action == "update" and not info()["available"]:
        raise UpdateError("Er is geen nieuwere versie dan je huidige; bijwerken is niet nodig")
    if action == "restore" and not re.fullmatch(r"backup-[0-9]{8}-[0-9]{6}\.tgz", arg):
        raise UpdateError("Ongeldige back-upnaam")
    if action != "restore":
        arg = ""                                           # alleen restore heeft een argument
    if action != "images":                                 # 'images' is alleen kijken: geen 'bezig'-melding
        STATUS.write_text(json.dumps({"state": "running", "action": action, "step": "Verzoek klaargezet",
                                      "from": __version__, "started": time.time(), "updated": time.time()}))
    tmp = REQUEST.with_suffix(".tmp")
    tmp.write_text(f"{action} {arg}".strip() + "\n")
    os.replace(tmp, REQUEST)
    if action != "images":
        what = {"update": "Update", "containers": "Containers bijwerken"}.get(action, "Herstellen " + arg)
        db.log("warn", "systeem", f"{what} gestart vanuit het dashboard")
