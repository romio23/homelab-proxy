"""Statistieken over geblokkeerde verzoeken: de gate schrijft elk geblokkeerd verzoek in blocks.jsonl; hier
worden die per uur, reden en land opgeteld en 14 dagen bewaard."""
import json
import time

from . import db
from .security import SEC_DIR

KEEP = 14 * 86400
MAX_READ = 4 * 1024 * 1024

db.execute("""CREATE TABLE IF NOT EXISTS block_stats (
    hour    INTEGER NOT NULL,
    cat     TEXT NOT NULL,
    country TEXT NOT NULL DEFAULT '',
    n       INTEGER NOT NULL,
    PRIMARY KEY (hour, cat, country)
)""")


def _events_after(ts: float) -> list[dict]:
    out = []
    for name in ("blocks.jsonl.1", "blocks.jsonl"):
        p = SEC_DIR / name
        if not p.exists():
            continue
        with open(p, "rb") as f:
            size = f.seek(0, 2)
            f.seek(max(0, size - MAX_READ))
            data = f.read()
        for line in data.splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("time", 0) > ts:
                out.append(e)
    out.sort(key=lambda e: e["time"])
    return out


def ingest(now: float | None = None) -> int:
    """Telt nieuwe geblokkeerde verzoeken bij. Geeft het aantal verwerkte verzoeken."""
    now = now or time.time()
    raw = db.get_setting("blockstats_last")
    last = float(raw) if raw else now - 3600            # eerste keer: het laatste uur meenemen
    events = _events_after(last)
    if not events:
        db.set_setting("blockstats_last", str(max(last, now - 5)))
        return 0
    agg: dict[tuple, int] = {}
    for e in events:
        key = (int(e["time"] // 3600), str(e.get("category") or "onbekend")[:40], str(e.get("country") or "")[:2])
        agg[key] = agg.get(key, 0) + 1
    for (hour, cat, cc), n in agg.items():
        db.execute("INSERT INTO block_stats(hour,cat,country,n) VALUES(?,?,?,?) "
                   "ON CONFLICT(hour,cat,country) DO UPDATE SET n = n + excluded.n", (hour, cat, cc, n))
    db.set_setting("blockstats_last", str(events[-1]["time"]))
    return len(events)


def prune(now: float | None = None) -> None:
    db.execute("DELETE FROM block_stats WHERE hour < ?", (int(((now or time.time()) - KEEP) // 3600),))


def summary(now: float | None = None) -> dict:
    now = now or time.time()
    cur = int(now // 3600)
    rows24 = db.query("SELECT hour, cat, country, n FROM block_stats WHERE hour > ?", (cur - 24,))
    rows7 = db.query("SELECT cat, country, SUM(n) AS n FROM block_stats WHERE hour > ? GROUP BY cat, country",
                     (cur - 7 * 24,))
    hours = [{"hour": (cur - 23 + i) * 3600, "n": 0} for i in range(24)]
    cats24: dict[str, int] = {}
    ctry24: dict[str, int] = {}
    for r in rows24:
        hours[r["hour"] - (cur - 23)]["n"] += r["n"]
        cats24[r["cat"]] = cats24.get(r["cat"], 0) + r["n"]
        if r["country"]:
            ctry24[r["country"]] = ctry24.get(r["country"], 0) + r["n"]
    cats7: dict[str, int] = {}
    ctry7: dict[str, int] = {}
    for r in rows7:
        cats7[r["cat"]] = cats7.get(r["cat"], 0) + r["n"]
        if r["country"]:
            ctry7[r["country"]] = ctry7.get(r["country"], 0) + r["n"]
    top = lambda d, k=5: [{"key": a, "n": b} for a, b in sorted(d.items(), key=lambda x: -x[1])[:k]]  # noqa: E731
    return {
        "hours": hours, "total_24h": sum(cats24.values()), "total_7d": sum(cats7.values()),
        "categories": [{"key": a, "h24": cats24.get(a, 0), "d7": cats7.get(a, 0)}
                       for a in sorted(set(cats24) | set(cats7), key=lambda x: -cats7.get(x, 0))],
        "countries_24h": top(ctry24), "countries_7d": top(ctry7),
        "since": (db.one("SELECT MIN(hour) AS h FROM block_stats") or {}).get("h"),
    }
