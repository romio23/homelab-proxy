"""SQLite-opslag voor domeinen, hosts, Proxmox-koppelingen, instellingen en logboek."""
import sqlite3
import threading
import time
from contextlib import contextmanager

from .config import DB_PATH

_lock = threading.RLock()
_conn = sqlite3.connect(DB_PATH, check_same_thread=False)
_conn.row_factory = sqlite3.Row
_conn.execute("PRAGMA journal_mode=WAL")
_conn.execute("PRAGMA foreign_keys=ON")

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS domains (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL UNIQUE,
    wildcard   INTEGER NOT NULL DEFAULT 1,   -- wildcard-cert *.domein + domein
    manage_dns INTEGER NOT NULL DEFAULT 1,   -- dashboard beheert A-records bij TransIP
    created    REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS pve_clusters (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    url          TEXT NOT NULL,              -- https://192.168.2.90:8006
    token_id     TEXT NOT NULL,              -- user@pve!tokennaam
    token_secret TEXT NOT NULL,
    verify_ssl   INTEGER NOT NULL DEFAULT 0,
    created      REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS hosts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    subdomain     TEXT NOT NULL,             -- '@' = het domein zelf
    domain_id     INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    target_scheme TEXT NOT NULL DEFAULT 'http',
    target_host   TEXT NOT NULL,
    target_port   INTEGER NOT NULL,
    pve_cluster   INTEGER REFERENCES pve_clusters(id) ON DELETE SET NULL,
    pve_node      TEXT,
    pve_type      TEXT,                      -- lxc | qemu
    pve_vmid      INTEGER,
    pve_name      TEXT,
    follow_ip     INTEGER NOT NULL DEFAULT 1, -- doel-IP automatisch bijwerken vanuit Proxmox
    enabled       INTEGER NOT NULL DEFAULT 1,
    manage_dns    INTEGER NOT NULL DEFAULT 1,
    auth_user     TEXT,
    auth_hash     TEXT,
    ip_allow      TEXT,                      -- komma-gescheiden CIDR's
    websocket     INTEGER NOT NULL DEFAULT 1,
    notes         TEXT,
    created       REAL NOT NULL,
    updated       REAL NOT NULL,
    UNIQUE(subdomain, domain_id)
);
CREATE TABLE IF NOT EXISTS log (
    id    INTEGER PRIMARY KEY AUTOINCREMENT,
    ts    REAL NOT NULL,
    level TEXT NOT NULL,
    area  TEXT NOT NULL,
    msg   TEXT NOT NULL
);
"""

with _lock:
    _conn.executescript(SCHEMA)
    _conn.commit()


def _migrate():
    """Kolommen toevoegen aan bestaande installaties."""
    def cols(table):
        return {r[1] for r in _conn.execute(f"PRAGMA table_info({table})").fetchall()}
    adds = [
        ("domains", "dns_provider", "TEXT NOT NULL DEFAULT 'transip'"),   # transip | cloudflare
        ("hosts", "expose", "TEXT NOT NULL DEFAULT 'direct'"),            # direct | cf_proxy | cf_tunnel
        ("hosts", "cf_access", "INTEGER NOT NULL DEFAULT 0"),
        ("hosts", "mfa", "INTEGER NOT NULL DEFAULT 0"),             # login met MFA (Authelia)
        ("hosts", "mfa_bypass", "TEXT"),                             # paden zonder MFA, komma-gescheiden
        ("hosts", "system", "TEXT"),                                 # 'authelia-portal' = automatisch beheerd
        ("hosts", "shield", "INTEGER NOT NULL DEFAULT 1"),          # beveiliging (CrowdSec/landen) toepassen
        ("hosts", "max_upload_mb", "INTEGER"),                       # NULL = geen limiet
        ("hosts", "rate_limit", "INTEGER"),                          # NULL = standaard (100/s), 0 = uit
    ]
    with _lock:
        for table, col, ddl in adds:
            if col not in cols(table):
                _conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
        _conn.commit()


_migrate()


@contextmanager
def tx():
    with _lock:
        try:
            yield _conn
            _conn.commit()
        except Exception:
            _conn.rollback()
            raise


def query(sql: str, args=()) -> list[dict]:
    with _lock:
        return [dict(r) for r in _conn.execute(sql, args).fetchall()]


def one(sql: str, args=()) -> dict | None:
    rows = query(sql, args)
    return rows[0] if rows else None


def execute(sql: str, args=()) -> int:
    with tx() as c:
        cur = c.execute(sql, args)
        return cur.lastrowid


def get_setting(key: str, default=None):
    r = one("SELECT value FROM settings WHERE key=?", (key,))
    return r["value"] if r else default


def set_setting(key: str, value) -> None:
    execute("INSERT INTO settings(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))


def log(level: str, area: str, msg: str) -> None:
    execute("INSERT INTO log(ts,level,area,msg) VALUES(?,?,?,?)", (time.time(), level, area, msg))
    # logboek begrensd houden
    execute("DELETE FROM log WHERE id < (SELECT MAX(id) - 2000 FROM log)")
    print(f"[{level}] {area}: {msg}", flush=True)
