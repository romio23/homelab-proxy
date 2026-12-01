"""Proxmox VE API: containers en VM's met hun IP-adressen ophalen."""
import asyncio
import ipaddress

import httpx


def _client(cl: dict) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url=cl["url"].rstrip("/") + "/api2/json",
        headers={"Authorization": f"PVEAPIToken={cl['token_id']}={cl['token_secret']}"},
        verify=bool(cl.get("verify_ssl")),
        timeout=10,
    )


def _usable(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.split("/")[0])
    except ValueError:
        return False
    return a.version == 4 and not (a.is_loopback or a.is_link_local)


async def _lxc_ips(c, node, vmid) -> list[str]:
    r = await c.get(f"/nodes/{node}/lxc/{vmid}/interfaces")
    if r.status_code != 200:
        return []
    ips = []
    for itf in r.json().get("data") or []:
        for key in ("inet", "ip-addresses"):
            v = itf.get(key)
            if isinstance(v, str) and _usable(v):
                ips.append(v.split("/")[0])
            elif isinstance(v, list):
                ips += [a["ip-address"] for a in v if _usable(a.get("ip-address", ""))]
    return ips


async def _qemu_ips(c, node, vmid) -> list[str]:
    r = await c.get(f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces")
    if r.status_code != 200:
        return []
    ips = []
    for itf in (r.json().get("data") or {}).get("result", []):
        if itf.get("name") == "lo":
            continue
        for a in itf.get("ip-addresses", []):
            if a.get("ip-address-type") == "ipv4" and _usable(a.get("ip-address", "")):
                ips.append(a["ip-address"])
    return ips


async def test(cl: dict) -> dict:
    async with _client(cl) as c:
        r = await c.get("/version")
        r.raise_for_status()
        ver = r.json()["data"]
        r = await c.get("/cluster/status")
        nodes = [n["name"] for n in (r.json().get("data") or []) if n.get("type") == "node"] if r.status_code == 200 else []
    return {"version": ver.get("version"), "nodes": nodes}


async def guests(cl: dict) -> list[dict]:
    """Alle LXC's en VM's in deze cluster/losse node, met IP's (alleen draaiende)."""
    async with _client(cl) as c:
        r = await c.get("/cluster/resources", params={"type": "vm"})
        r.raise_for_status()
        items = r.json().get("data") or []

        async def enrich(it):
            g = {
                "cluster_id": cl["id"],
                "cluster": cl["name"],
                "node": it.get("node"),
                "type": it.get("type"),          # lxc | qemu
                "vmid": it.get("vmid"),
                "name": it.get("name") or f"{it.get('type')}-{it.get('vmid')}",
                "status": it.get("status"),
                "tags": [t for t in (it.get("tags") or "").split(";") if t],
                "ips": [],
                "template": bool(it.get("template")),
            }
            if g["status"] == "running" and not g["template"]:
                try:
                    if g["type"] == "lxc":
                        g["ips"] = await _lxc_ips(c, g["node"], g["vmid"])
                    else:
                        g["ips"] = await _qemu_ips(c, g["node"], g["vmid"])
                except httpx.HTTPError:
                    pass
            return g

        result = await asyncio.gather(*(enrich(i) for i in items if not i.get("template")))
    return sorted(result, key=lambda g: (g["node"] or "", g["vmid"] or 0))
