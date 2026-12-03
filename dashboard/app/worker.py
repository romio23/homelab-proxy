"""Achtergrondtaken: health checks, Proxmox IP-sync en DNS/DDNS-sync."""
import asyncio
import json
import time

import httpx

from . import config, db, history, proxmox, traefik_cfg
from .cloudflare import CFError, client as cf, fetch_cf_ips
from .transip import TransIPError, client as transip, public_ip

state = {
    "health": {},            # host_id -> {"up": bool, "ms": int, "checked": ts}
    "public_ip": None,
    "public_ip_checked": None,
    "dns_last_run": None,
    "dns_last_result": [],
    "guests": [],
    "guests_checked": None,
    "guests_errors": {},
    "traefik_up": None,
    "cf_ips": None,
}

_dns_lock = asyncio.Lock()


# ---------------- health ----------------
async def _tcp_check(host: str, port: int) -> tuple[bool, int]:
    t = time.perf_counter()
    try:
        _r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=3)
        w.close()
        try:
            await w.wait_closed()
        except Exception:  # noqa: BLE001
            pass
        return True, int((time.perf_counter() - t) * 1000)
    except Exception:  # noqa: BLE001
        return False, 0


async def check_health():
    hosts = db.query("SELECT id, target_host, target_port FROM hosts")
    results = await asyncio.gather(*(_tcp_check(h["target_host"], h["target_port"]) for h in hosts))
    now = time.time()
    state["health"] = {h["id"]: {"up": up, "ms": ms, "checked": now} for h, (up, ms) in zip(hosts, results)}
    history.record(state["health"], now)
    if now - state.get("history_pruned", 0) > 3600:
        state["history_pruned"] = now
        history.prune(now)
    try:
        async with httpx.AsyncClient(timeout=3) as c:
            r = await c.get(f"{config.TRAEFIK_API}/ping")
        state["traefik_up"] = r.status_code == 200
    except Exception:  # noqa: BLE001
        state["traefik_up"] = False


# ---------------- Proxmox ----------------
async def sync_guests() -> list[dict]:
    clusters = db.query("SELECT * FROM pve_clusters")
    allg, errors = [], {}
    for cl in clusters:
        try:
            allg += await proxmox.guests(cl)
        except Exception as e:  # noqa: BLE001
            errors[cl["name"]] = str(e)
    state["guests"], state["guests_errors"], state["guests_checked"] = allg, errors, time.time()

    # Doel-IP volgen als een container een ander IP krijgt
    changed = False
    by_key = {(g["cluster_id"], g["type"], g["vmid"]): g for g in allg}
    for h in db.query("SELECT * FROM hosts WHERE follow_ip=1 AND pve_vmid IS NOT NULL"):
        g = by_key.get((h["pve_cluster"], h["pve_type"], h["pve_vmid"]))
        if not g:
            continue
        if g["node"] != h["pve_node"] or g["name"] != h["pve_name"]:
            db.execute("UPDATE hosts SET pve_node=?, pve_name=? WHERE id=?", (g["node"], g["name"], h["id"]))
        if g["ips"] and h["target_host"] not in g["ips"]:
            db.execute("UPDATE hosts SET target_host=?, updated=? WHERE id=?", (g["ips"][0], time.time(), h["id"]))
            db.log("info", "proxmox", f"{g['name']} ({g['vmid']}) heeft nieuw IP {h['target_host']} → {g['ips'][0]}")
            changed = True
    if changed:
        traefik_cfg.write()
    return allg


# ---------------- DNS / DDNS ----------------
def _managed_key(domain: str) -> str:
    return f"dns_managed:{domain}"


def _record_name(sub: str) -> str:
    return "@" if sub in ("", "@") else sub


def _log_once(level: str, msg: str, repeat_after: float = 24 * 3600):
    """Logt een melding die elke DNS-controle terugkomt maar één keer, en opnieuw na repeat_after seconden
    (of zodra de melding verandert). Zo loopt het logboek niet vol met dezelfde regel."""
    seen = json.loads(db.get_setting("dns_log_seen", "{}") or "{}")
    now = time.time()
    seen = {k: v for k, v in seen.items() if now - v < repeat_after}
    if msg in seen:
        return False
    seen[msg] = now
    db.set_setting("dns_log_seen", json.dumps(dict(list(seen.items())[-100:])))
    db.log(level, "dns", msg)
    return True


async def _transip_domain(d: dict, ip: str, out: list):
    managed_before = set(json.loads(db.get_setting(_managed_key(d["name"]), "[]")))
    wanted = {_record_name(h["subdomain"]) for h in db.query(
        "SELECT subdomain FROM hosts WHERE domain_id=? AND enabled=1 AND manage_dns=1 AND expose='direct'",
        (d["id"],))}
    for name in sorted(wanted):
        res = await transip.ensure_record(d["name"], name, ip)
        if res != "ok":
            out.append(res)
            if res.startswith("overgeslagen"):
                _log_once("info", res)
            else:
                db.log("info", "dns", res)
    for name in sorted(managed_before - wanted):
        res = await transip.remove_record(d["name"], name)
        out.append(res)
        db.log("info", "dns", res)
    db.set_setting(_managed_key(d["name"]), json.dumps(sorted(wanted)))


async def _cloudflare_domain(d: dict, ip: str | None, out: list):
    hosts = db.query("SELECT subdomain, expose FROM hosts WHERE domain_id=? AND enabled=1 AND manage_dns=1",
                     (d["id"],))
    tunnel = cf.tunnel
    wanted = {}
    for h in hosts:
        name = traefik_cfg.fqdn(h["subdomain"], d["name"])
        if h["expose"] == "cf_tunnel":
            if not tunnel:
                out.append(f"{name}: geen CF_TUNNEL_TOKEN — tunnel-record overgeslagen")
                continue
            wanted[name] = {"type": "CNAME", "content": f"{tunnel[1]}.cfargotunnel.com", "proxied": True}
        else:
            if not ip:
                continue
            wanted[name] = {"type": "A", "content": ip, "proxied": h["expose"] == "cf_proxy"}
    for res in await cf.sync_zone(d["name"], wanted):
        out.append(res)
        if res.startswith("overgeslagen"):
            _log_once("warn", res)
        else:
            db.log("info", "dns", res)
    if any(h["expose"] == "cf_proxy" for h in hosts) and not db.get_setting(f"cf_ssl_strict:{d['name']}"):
        try:
            res = await cf.ensure_ssl_strict(d["name"])
            db.set_setting(f"cf_ssl_strict:{d['name']}", "1")
            if res != "ok":
                out.append(res)
                db.log("info", "cloudflare", res)
        except CFError as e:
            out.append(f"Zet in Cloudflare SSL/TLS op 'Full (strict)' voor {d['name']} ({e})")


async def _cloudflare_edge(out: list):
    """Tunnel-routes en Access-applicaties gelijk trekken met de hosts."""
    if not (cf.configured and cf.tunnel):
        return
    rows = db.query("SELECT h.subdomain, h.expose, h.cf_access, d.name AS domain FROM hosts h "
                    "JOIN domains d ON d.id=h.domain_id WHERE h.enabled=1 AND d.dns_provider='cloudflare'")
    tunnel_hosts = [traefik_cfg.fqdn(r["subdomain"], r["domain"]) for r in rows if r["expose"] == "cf_tunnel"]
    access_hosts = [traefik_cfg.fqdn(r["subdomain"], r["domain"]) for r in rows
                    if r["cf_access"] and r["expose"] in ("cf_tunnel", "cf_proxy")]
    try:
        res = await cf.set_tunnel_ingress(tunnel_hosts)
        if res != "ok":
            out.append(res)
            db.log("info", "tunnel", res)
    except CFError as e:
        out.append(f"Tunnel: {e}")
        db.log("error", "tunnel", str(e))
    try:
        emails = [e.strip().lower() for e in (db.get_setting("cf_access_emails", "") or "").split(",") if e.strip()]
        for res in await cf.sync_access(access_hosts, emails):
            out.append(res)
            db.log("info", "access", res)
    except CFError as e:
        out.append(f"Access: {e}")
        db.log("error", "access", str(e))


async def sync_dns(force_ip: bool = True) -> list[str]:
    """Houdt DNS (TransIP of Cloudflare), tunnel-routes en Access gelijk aan de gepubliceerde hosts."""
    async with _dns_lock:
        out = []
        domains = [d for d in db.query("SELECT * FROM domains") if d["manage_dns"]]
        need_ip = bool(db.query(
            "SELECT h.id FROM hosts h JOIN domains d ON d.id=h.domain_id "
            "WHERE h.enabled=1 AND h.manage_dns=1 AND h.expose!='cf_tunnel' AND d.manage_dns=1 LIMIT 1"))
        ip = None
        if need_ip or not state["public_ip"]:
            try:
                ip = await public_ip()
                prev_ip = state["public_ip"] or db.get_setting("last_public_ip")
                if prev_ip and prev_ip != ip:
                    db.log("warn", "dns", f"Publiek IP gewijzigd: {prev_ip} → {ip}")
                state["public_ip"], state["public_ip_checked"] = ip, time.time()
                db.set_setting("last_public_ip", ip)
            except TransIPError as e:
                if need_ip:
                    out.append(str(e))
                    db.log("error", "dns", str(e))
        ip = ip or state["public_ip"]

        for d in domains:
            try:
                if d["dns_provider"] == "cloudflare":
                    if not cf.configured:
                        out.append(f"{d['name']}: Cloudflare niet geconfigureerd (CF_API_TOKEN)")
                        continue
                    await _cloudflare_domain(d, ip, out)
                else:
                    if not transip.configured:
                        out.append(f"{d['name']}: TransIP niet geconfigureerd")
                        continue
                    if ip:
                        await _transip_domain(d, ip, out)
            except (TransIPError, CFError) as e:
                out.append(f"{d['name']}: {e}")
                _log_once("error", f"{d['name']}: {e}", repeat_after=6 * 3600)   # dezelfde fout niet elke 5 minuten

        await _cloudflare_edge(out)

        if not out:
            out.append(f"Alles up-to-date{f' (publiek IP {ip})' if ip else ''}")
        state["dns_last_result"], state["dns_last_run"] = out, time.time()
        return out


async def security_maintenance():
    from . import security
    security.rotate_access_log()
    await security.update_lists()
    # De landendatabase altijd klaarzetten (klein), ook als landblokkering nog uit staat: zo is hij er meteen
    # als je het aanzet. Doet niets als CrowdSec zijn eigen database meelevert of de bestaande nog actueel is.
    await security.update_geoip()


async def scheduled_backup():
    from . import backup, notify
    cfg = backup.settings()
    age = backup.last_age_hours()
    if not cfg["enabled"] or (age is not None and age < 24):
        return
    try:
        await asyncio.to_thread(backup.create, "automatisch")
    except backup.BackupError as e:
        await notify.notify("backup_failed", "Automatische back-up mislukt", str(e), key="backup", cooldown=6 * 3600)


async def block_stats():
    from . import blockstats
    await asyncio.to_thread(blockstats.ingest)
    if time.time() - state.get("stats_pruned", 0) > 6 * 3600:
        state["stats_pruned"] = time.time()
        await asyncio.to_thread(blockstats.prune)


async def check_update():
    from . import notify, updater
    info = await updater.check()
    if info["available"]:
        await notify.notify("update", f"Homelab Proxy {info['latest']} is beschikbaar",
                            f"Je draait {info['current']}. Update in het dashboard via Systeem → Updates.",
                            key=f"update:{info['latest']}", cooldown=30 * 86400, level="info")


async def check_images():
    from . import images, notify
    info = await images.refresh(force=True)
    if info["updates"]:
        names = ", ".join(sorted(i.split("/")[-1] for i in info["updates"]))
        sig = ",".join(sorted(r["image"] + (r["latest"] or "") for r in info["images"] if r.get("update")))
        await notify.notify("images", f"Nieuwere versie van een container: {names}",
                            "Werk de containers bij in het dashboard via Systeem → Containers.",
                            key="images:" + sig, cooldown=30 * 86400, level="info")


async def refresh_cf_ips():
    ips = await fetch_cf_ips()
    if ips != traefik_cfg.CF_IPS:
        traefik_cfg.CF_IPS[:] = ips
        traefik_cfg.write()
    state["cf_ips"] = ips


async def _notify_checks():
    from . import notify
    await notify.check_all()


# ---------------- loops ----------------
async def _loop(fn, interval: int, delay: int = 0):
    await asyncio.sleep(delay)
    while True:
        try:
            await fn()
        except Exception as e:  # noqa: BLE001
            db.log("error", fn.__name__, str(e))
        await asyncio.sleep(interval)


def start() -> list[asyncio.Task]:
    return [
        asyncio.create_task(_loop(check_health, config.HEALTH_INTERVAL, 2)),
        asyncio.create_task(_loop(sync_guests, config.PVE_SYNC_INTERVAL, 3)),
        asyncio.create_task(_loop(refresh_cf_ips, 24 * 3600, 5)),
        asyncio.create_task(_loop(security_maintenance, 3600, 30)),
        asyncio.create_task(_loop(sync_dns, config.DDNS_INTERVAL, 10)),
        asyncio.create_task(_loop(_notify_checks, 60, 90)),
        asyncio.create_task(_loop(block_stats, 60, 45)),
        asyncio.create_task(_loop(check_update, 6 * 3600, 60)),
        asyncio.create_task(_loop(scheduled_backup, 3600, 120)),
        asyncio.create_task(_loop(check_images, 12 * 3600, 150)),
    ]
