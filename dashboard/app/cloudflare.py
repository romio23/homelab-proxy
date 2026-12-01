"""Cloudflare API v4: zones/DNS, Tunnel-ingress en Access-applicaties."""
import base64
import json

import httpx

from . import config


class CFError(Exception):
    pass


def tunnel_ids() -> tuple[str, str] | None:
    """(account_id, tunnel_id) uit het tunnel-token (base64 JSON met a/t/s)."""
    tok = config.CF_TUNNEL_TOKEN
    if not tok:
        return None
    try:
        raw = base64.b64decode(tok + "=" * (-len(tok) % 4))
        d = json.loads(raw)
        return d["a"], d["t"]
    except Exception:  # noqa: BLE001
        return None


class Cloudflare:
    def __init__(self):
        self._zones: dict[str, str] = {}

    @property
    def configured(self) -> bool:
        return bool(config.CF_API_TOKEN)

    @property
    def tunnel(self) -> tuple[str, str] | None:
        return tunnel_ids()

    async def _req(self, method: str, path: str, params=None, payload=None):
        if not self.configured:
            raise CFError("Cloudflare niet geconfigureerd (CF_API_TOKEN ontbreekt in .env)")
        if method != "GET" and config.CF_READ_ONLY:
            raise CFError("Cloudflare staat in read-only modus (CF_READ_ONLY=true)")
        async with httpx.AsyncClient(timeout=30) as c:
            r = await c.request(method, f"{config.CF_API}{path}", params=params, json=payload,
                                headers={"Authorization": f"Bearer {config.CF_API_TOKEN}"})
        try:
            data = r.json()
        except ValueError:
            raise CFError(f"Cloudflare {method} {path} → {r.status_code}") from None
        if r.status_code >= 400 or not data.get("success", False):
            msgs = "; ".join(f"{e.get('code')}: {e.get('message')}" for e in data.get("errors", [])) or r.text[:200]
            raise CFError(f"Cloudflare {method} {path.split('?')[0]} → {r.status_code}: {msgs}")
        return data

    async def _all(self, path: str, params=None) -> list:
        out, page = [], 1
        while True:
            p = {"per_page": 100, "page": page, **(params or {})}
            d = await self._req("GET", path, params=p)
            out += d.get("result") or []
            info = d.get("result_info") or {}
            if page >= (info.get("total_pages") or 1):
                return out
            page += 1

    # ---------- zones / DNS ----------
    async def list_zones(self) -> list[dict]:
        zones = await self._all("/zones")
        self._zones = {z["name"]: z["id"] for z in zones}
        return [{"name": z["name"], "id": z["id"], "status": z.get("status"),
                 "plan": (z.get("plan") or {}).get("name"),
                 "name_servers": z.get("name_servers") or []} for z in zones]

    async def zone_id(self, domain: str) -> str:
        if domain not in self._zones:
            await self.list_zones()
        zid = self._zones.get(domain)
        if not zid:
            raise CFError(f"Zone {domain} niet gevonden in je Cloudflare-account (of token heeft geen toegang)")
        return zid

    async def list_dns(self, domain: str) -> list[dict]:
        zid = await self.zone_id(domain)
        return await self._all(f"/zones/{zid}/dns_records")

    async def sync_zone(self, domain: str, wanted: dict[str, dict]) -> list[str]:
        """
        wanted: {fqdn: {"type": "A"|"CNAME", "content": str, "proxied": bool}}
        Raakt alleen records met de markering CF_MARK aan; bestaande eigen records blijven staan.
        """
        zid = await self.zone_id(domain)
        records = await self._all(f"/zones/{zid}/dns_records")
        out = []
        by_name: dict[str, list] = {}
        for r in records:
            if r["type"] in ("A", "AAAA", "CNAME"):
                by_name.setdefault(r["name"], []).append(r)
        mine = lambda r: (r.get("comment") or "") == config.CF_MARK  # noqa: E731

        for name, spec in sorted(wanted.items()):
            existing = by_name.get(name, [])
            foreign = [r for r in existing if not mine(r)]
            own = [r for r in existing if mine(r)]
            if foreign:
                out.append(f"overgeslagen: {name} heeft al een eigen {foreign[0]['type']}-record (niet door dit dashboard gemaakt)")
                continue
            body = {"type": spec["type"], "name": name, "content": spec["content"], "ttl": 1,
                    "proxied": spec["proxied"], "comment": config.CF_MARK}
            same = [r for r in own if r["type"] == spec["type"]]
            for r in own:
                if r not in same[:1]:
                    await self._req("DELETE", f"/zones/{zid}/dns_records/{r['id']}")
            if same:
                r = same[0]
                if r["content"] != spec["content"] or bool(r.get("proxied")) != spec["proxied"]:
                    await self._req("PATCH", f"/zones/{zid}/dns_records/{r['id']}", payload=body)
                    out.append(f"bijgewerkt: {name} → {spec['type']} {spec['content']}{' (proxied)' if spec['proxied'] else ''}")
            else:
                await self._req("POST", f"/zones/{zid}/dns_records", payload=body)
                out.append(f"aangemaakt: {name} → {spec['type']} {spec['content']}{' (proxied)' if spec['proxied'] else ''}")

        for name, recs in by_name.items():
            if name in wanted:
                continue
            for r in recs:
                if mine(r):
                    await self._req("DELETE", f"/zones/{zid}/dns_records/{r['id']}")
                    out.append(f"verwijderd: {r['type']} {name}")
        return out

    async def ensure_ssl_strict(self, domain: str) -> str:
        zid = await self.zone_id(domain)
        cur = (await self._req("GET", f"/zones/{zid}/settings/ssl"))["result"]["value"]
        if cur == "strict":
            return "ok"
        await self._req("PATCH", f"/zones/{zid}/settings/ssl", payload={"value": "strict"})
        return f"SSL-modus van {domain}: {cur} → Full (strict)"

    # ---------- tunnel ----------
    async def tunnel_info(self) -> dict:
        ids = self.tunnel
        if not ids:
            raise CFError("Geen (geldig) CF_TUNNEL_TOKEN in .env")
        acc, tid = ids
        t = (await self._req("GET", f"/accounts/{acc}/cfd_tunnel/{tid}"))["result"]
        return {"id": tid, "account": acc, "name": t.get("name"), "status": t.get("status"),
                "connections": [{"colo": c.get("colo_name"), "origin_ip": c.get("origin_ip"),
                                 "opened": c.get("opened_at")} for c in t.get("connections") or []],
                "cname": f"{tid}.cfargotunnel.com"}

    async def tunnel_ingress(self) -> list[dict]:
        acc, tid = self.tunnel
        d = (await self._req("GET", f"/accounts/{acc}/cfd_tunnel/{tid}/configurations"))["result"] or {}
        return ((d.get("config") or {}).get("ingress")) or []

    async def set_tunnel_ingress(self, hostnames: list[str]) -> str:
        acc, tid = self.tunnel
        ingress = [{"hostname": h, "service": config.TUNNEL_ORIGIN,
                    "originRequest": {"originServerName": h, "http2Origin": True}} for h in sorted(hostnames)]
        ingress.append({"service": "http_status:404"})
        current = await self.tunnel_ingress()
        if [(i.get("hostname"), i.get("service")) for i in current] == [(i.get("hostname"), i["service"]) for i in ingress]:
            return "ok"
        await self._req("PUT", f"/accounts/{acc}/cfd_tunnel/{tid}/configurations",
                        payload={"config": {"ingress": ingress}})
        return f"tunnel-routes bijgewerkt ({len(hostnames)} host(s))"

    # ---------- Access ----------
    async def _policy(self, acc: str, emails: list[str]) -> str:
        include = []
        for e in emails:
            include.append({"email_domain": {"domain": e[1:]}} if e.startswith("@") else {"email": {"email": e}})
        body = {"name": config.CF_ACCESS_PREFIX + "toegestaan", "decision": "allow", "include": include}
        pols = await self._all(f"/accounts/{acc}/access/policies")
        mine = [p for p in pols if p.get("name") == body["name"]]
        if mine:
            if mine[0].get("include") != include or mine[0].get("decision") != "allow":
                await self._req("PUT", f"/accounts/{acc}/access/policies/{mine[0]['id']}", payload=body)
            return mine[0]["id"]
        return (await self._req("POST", f"/accounts/{acc}/access/policies", payload=body))["result"]["id"]

    async def sync_access(self, hostnames: list[str], emails: list[str]) -> list[str]:
        ids = self.tunnel
        if not ids:
            raise CFError("Voor Access is het account-ID nodig: zet CF_TUNNEL_TOKEN in .env")
        acc = ids[0]
        out = []
        apps = await self._all(f"/accounts/{acc}/access/apps")
        mine = {a["domain"]: a for a in apps if (a.get("name") or "").startswith(config.CF_ACCESS_PREFIX)}
        if hostnames:
            if not emails:
                return ["Access overgeslagen: vul eerst toegestane e-mailadressen in (Cloudflare-pagina)"]
            pid = await self._policy(acc, emails)
            for h in sorted(hostnames):
                body = {"name": config.CF_ACCESS_PREFIX + h, "domain": h, "type": "self_hosted",
                        "session_duration": "24h", "app_launcher_visible": False,
                        "policies": [{"id": pid, "precedence": 1}]}
                if h in mine:
                    have = [p.get("id") for p in mine[h].get("policies") or []]
                    if have != [pid]:
                        await self._req("PUT", f"/accounts/{acc}/access/apps/{mine[h]['id']}", payload=body)
                else:
                    await self._req("POST", f"/accounts/{acc}/access/apps", payload=body)
                    out.append(f"Access-login aangezet voor {h}")
        for dom, a in mine.items():
            if dom not in hostnames:
                await self._req("DELETE", f"/accounts/{acc}/access/apps/{a['id']}")
                out.append(f"Access-login verwijderd voor {dom}")
        return out


async def fetch_cf_ips() -> list[str]:
    try:
        ips = []
        async with httpx.AsyncClient(timeout=10) as c:
            for u in ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"):
                r = await c.get(u)
                r.raise_for_status()
                ips += [line.strip() for line in r.text.splitlines() if line.strip()]
        return ips or config.CF_IPS_FALLBACK
    except Exception:  # noqa: BLE001
        return config.CF_IPS_FALLBACK


client = Cloudflare()
