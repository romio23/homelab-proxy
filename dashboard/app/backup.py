"""Back-ups van instellingen, geheimen, MFA-gegevens en certificaten, en herstellen daarvan.

Een back-up is één .tgz met dezelfde mapindeling als de installatie (data/, authelia/, traefik/letsencrypt/,
secrets/, .env), zodat herstellen simpelweg uitpakken in de installatiemap is. Het herstellen zelf doet het
hulpscript (scripts/self-update.sh), want daarvoor moeten containers even stoppen."""
import io
import json
import os
import re
import sqlite3
import tarfile
import tempfile
import time
from pathlib import Path

from . import config, db
from .version import __version__

DIR = config.DATA_DIR / "backups"
NAME_RE = re.compile(r"^backup-[0-9]{8}-[0-9]{6}\.tgz$")
MAX_UPLOAD = 300 * 1024 * 1024
ROOTS = {  # pad in de container → pad in het archief
    "data": (config.DATA_DIR, "data"),
    "authelia": (Path(os.environ.get("AUTHELIA_DIR", "./authelia")), "authelia"),
    "letsencrypt": (config.ACME_JSON.parent, "traefik/letsencrypt"),
}
EXTRA_FILES = [(config.TRANSIP_KEY_PATH, "secrets/transip.key"),
               (Path(os.environ.get("ENV_FILE", "/app-env/.env")), ".env")]
SKIP_DATA = {"backups", "update-request", "update-request.tmp", "update-status.json", "updater-installed",
             "restore-staging"}
SKIP_DIRS_REL = {("data", "security", "lists"), ("data", "security", "geoip")}   # worden vanzelf opnieuw opgehaald


class BackupError(Exception):
    pass


def _cfg() -> dict:
    try:
        c = json.loads(db.get_setting("backup_cfg", "") or "{}")
    except ValueError:
        c = {}
    return {"enabled": bool(c.get("enabled", True)), "keep": int(c.get("keep", 7))}


def settings() -> dict:
    return _cfg()


def save_settings(enabled: bool, keep: int) -> None:
    if not 1 <= keep <= 60:
        raise BackupError("Bewaar tussen 1 en 60 back-ups")
    db.set_setting("backup_cfg", json.dumps({"enabled": bool(enabled), "keep": keep}))


def _sqlite_copy(src: Path) -> bytes:
    """Consistente kopie van een draaiende SQLite-database."""
    with tempfile.TemporaryDirectory() as td:
        dst = Path(td) / "copy.db"
        a = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=10)
        b = sqlite3.connect(dst)
        try:
            a.backup(b)
        finally:
            b.close()
            a.close()
        return dst.read_bytes()


def _add_bytes(tar: tarfile.TarFile, arcname: str, data: bytes, mode=0o600):
    ti = tarfile.TarInfo(arcname)
    ti.size, ti.mtime, ti.mode = len(data), int(time.time()), mode
    tar.addfile(ti, io.BytesIO(data))


def _add_tree(tar: tarfile.TarFile, root: Path, arc_root: str):
    if not root.exists():
        return
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if arc_root == "data":
            if rel.parts and rel.parts[0] in SKIP_DATA:
                continue
            if any(tuple(("data",) + rel.parts[:len(s) - 1]) == s for s in SKIP_DIRS_REL):
                continue
        if p.is_symlink() or not p.is_file() or p.name.endswith(("-wal", "-shm", "-journal")):
            continue                                       # WAL/SHM horen bij de draaiende database: niet meenemen
        arc = f"{arc_root}/{rel.as_posix()}"
        try:
            if p.suffix in (".db", ".sqlite3") and p.stat().st_size > 0:
                _add_bytes(tar, arc, _sqlite_copy(p))
            else:
                tar.add(p, arcname=arc, recursive=False)
        except (OSError, sqlite3.Error):
            continue                                       # bestand verdween of is vergrendeld: overslaan


def create(reason: str = "handmatig") -> dict:
    DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(DIR, 0o700)
    name = time.strftime("backup-%Y%m%d-%H%M%S.tgz")
    path = DIR / name
    tmp = path.with_suffix(".part")
    try:
        with tarfile.open(tmp, "w:gz") as tar:
            for _k, (root, arc) in ROOTS.items():
                _add_tree(tar, root, arc)
            for src, arc in EXTRA_FILES:
                if src.is_file():
                    tar.add(src, arcname=arc, recursive=False)
            _add_bytes(tar, "data/backup-info.json", json.dumps(
                {"version": __version__, "created": time.time(), "reason": reason}).encode())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception as e:  # noqa: BLE001
        tmp.unlink(missing_ok=True)
        db.log("error", "back-up", f"Back-up mislukt: {e}")
        raise BackupError(f"Back-up mislukt: {e}") from None
    prune()
    db.log("info", "back-up", f"Back-up gemaakt: {name} ({path.stat().st_size // 1024} kB, {reason})")
    return _item(path)


def _item(p: Path) -> dict:
    st = p.stat()
    return {"name": p.name, "size": st.st_size, "created": st.st_mtime}


def list_backups() -> list[dict]:
    if not DIR.exists():
        return []
    return sorted((_item(p) for p in DIR.iterdir() if NAME_RE.match(p.name)), key=lambda x: -x["created"])


def prune() -> None:
    keep = _cfg()["keep"]
    for item in list_backups()[keep:]:
        (DIR / item["name"]).unlink(missing_ok=True)


def path_of(name: str) -> Path:
    if not NAME_RE.match(name or ""):
        raise BackupError("Ongeldige back-upnaam")
    p = DIR / name
    if not p.is_file():
        raise BackupError("Back-up niet gevonden")
    return p


def delete(name: str) -> None:
    path_of(name).unlink()
    db.log("info", "back-up", f"Back-up verwijderd: {name}")


def validate_archive(path: Path) -> None:
    """Een geüploade back-up moet er echt uitzien en mag niets buiten de installatiemap schrijven."""
    ok_prefix = ("data/", "authelia/", "traefik/letsencrypt/", "secrets/")
    found_db = False
    try:
        with tarfile.open(path, "r:gz") as tar:
            for m in tar:
                n = m.name[2:] if m.name.startswith("./") else m.name
                if m.issym() or m.islnk() or m.isdev() or n.startswith("/") or ".." in Path(n).parts:
                    raise BackupError(f"Onveilig bestand in de back-up: {m.name}")
                if not (n == ".env" or n.startswith(ok_prefix)):
                    raise BackupError(f"Onverwacht bestand in de back-up: {m.name}")
                found_db |= n == "data/dashboard.db"
    except (tarfile.TarError, OSError, EOFError) as e:
        raise BackupError(f"Geen geldige back-up: {e}") from None
    if not found_db:
        raise BackupError("Dit lijkt geen back-up van Homelab Proxy (data/dashboard.db ontbreekt)")


def store_upload(data: bytes) -> dict:
    if len(data) > MAX_UPLOAD:
        raise BackupError("Bestand is te groot")
    DIR.mkdir(parents=True, exist_ok=True)
    name = time.strftime("backup-%Y%m%d-%H%M%S.tgz")
    path = DIR / name
    tmp = path.with_suffix(".part")
    tmp.write_bytes(data)
    try:
        validate_archive(tmp)
    except BackupError:
        tmp.unlink(missing_ok=True)
        raise
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    db.log("info", "back-up", f"Back-up geüpload: {name}")
    return _item(path)


def last_age_hours() -> float | None:
    items = list_backups()
    return (time.time() - items[0]["created"]) / 3600 if items else None
