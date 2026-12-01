"""Bereikbaarheidsgeschiedenis per host: elke controle (±1 per minuut) wordt 7 dagen bewaard."""
import time

from . import db

RETENTION = 7 * 86400
BUCKET = 1800                                   # 30 minuten per blokje in de 24-uurs-balk

db.execute("""CREATE TABLE IF NOT EXISTS health_log (
    host_id INTEGER NOT NULL,
    ts      REAL NOT NULL,
    up      INTEGER NOT NULL,
    ms      INTEGER NOT NULL DEFAULT 0
)""")
db.execute("CREATE INDEX IF NOT EXISTS idx_health_host_ts ON health_log(host_id, ts)")


def record(health: dict, now: float | None = None) -> None:
    """health: host_id -> {"up": bool, "ms": int}"""
    now = now or time.time()
    for hid, st in health.items():
        db.execute("INSERT INTO health_log(host_id, ts, up, ms) VALUES(?,?,?,?)",
                   (hid, now, 1 if st["up"] else 0, int(st.get("ms") or 0)))


def prune(now: float | None = None) -> None:
    db.execute("DELETE FROM health_log WHERE ts < ?", ((now or time.time()) - RETENTION,))
    db.execute("DELETE FROM health_log WHERE host_id NOT IN (SELECT id FROM hosts)")


def uptime_all(hours: int = 24, now: float | None = None) -> dict[int, float]:
    """host_id -> percentage bereikbaar over de laatste `hours` uur (alleen hosts met metingen)."""
    since = (now or time.time()) - hours * 3600
    rows = db.query("SELECT host_id, AVG(up) AS r FROM health_log WHERE ts >= ? GROUP BY host_id", (since,))
    return {r["host_id"]: round(r["r"] * 100, 1) for r in rows}


def detail(host_id: int, now: float | None = None) -> dict:
    now = now or time.time()
    since24 = now - 86400
    rows = db.query("SELECT ts, up, ms FROM health_log WHERE host_id=? AND ts >= ? ORDER BY ts", (host_id, since24))
    n = int(86400 / BUCKET)
    sums = [[0, 0] for _ in range(n)]            # [metingen, up]
    for r in rows:
        i = min(n - 1, int((r["ts"] - since24) / BUCKET))
        sums[i][0] += 1
        sums[i][1] += r["up"]
    buckets = [None if c == 0 else round(u / c, 2) for c, u in sums]
    ups = [r["ms"] for r in rows if r["up"] and r["ms"]]
    d7 = db.one("SELECT AVG(up) AS r, COUNT(*) AS c, MIN(ts) AS first FROM health_log WHERE host_id=? AND ts >= ?",
                (host_id, now - RETENTION))
    # laatste storingen: aaneengesloten reeksen 'down'
    week = db.query("SELECT ts, up FROM health_log WHERE host_id=? AND ts >= ? ORDER BY ts", (host_id, now - RETENTION))
    incidents, start, last = [], None, None
    for r in week:
        if not r["up"] and start is None:
            start = r["ts"]
        if r["up"] and start is not None:
            incidents.append({"start": start, "end": r["ts"]})
            start = None
        last = r["ts"]
    if start is not None:
        incidents.append({"start": start, "end": None})
    return {
        "buckets": buckets, "bucket_seconds": BUCKET, "since": since24,
        "uptime_24h": round(sum(r["up"] for r in rows) / len(rows) * 100, 1) if rows else None,
        "uptime_7d": round(d7["r"] * 100, 1) if d7 and d7["c"] else None,
        "avg_ms": int(sum(ups) / len(ups)) if ups else None,
        "since_first": d7["first"] if d7 else None,
        "incidents": incidents[-8:][::-1],
    }
