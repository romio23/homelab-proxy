"""Minimale TransIP REST API v6-client (auth + domeinen + DNS)."""
import base64
import json
import secrets
import time

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from . import config


class TransIPError(Exception):
    pass


def _fq(name: str, domain: str) -> str:
    return domain if name == "@" else f"{name}.{domain}"


class TransIP:
    def __init__(self):
        self._token: str | None = None
        self._token_exp = 0.0
        self._key = None

    # ---------- auth ----------
    @property
    def configured(self) -> bool:
        return bool(config.TRANSIP_LOGIN) and config.TRANSIP_KEY_PATH.is_file()

    def _private_key(self):
        if self._key is None:
            pem = config.TRANSIP_KEY_PATH.read_bytes()
            self._key = serialization.load_pem_private_key(pem, password=None)
        return self._key

    def sign(self, body: bytes) -> str:
        sig = self._private_key().sign(body, padding.PKCS1v15(), hashes.SHA512())
        return base64.b64encode(sig).decode()

    async def _get_token(self) -> str:
        if self._token and time.time() < self._token_exp - 60:
            return self._token
        if not self.configured:
            raise TransIPError("TransIP niet geconfigureerd (TRANSIP_LOGIN of key-bestand ontbreekt)")
        body = json.dumps({
            "login": config.TRANSIP_LOGIN,
            "nonce": secrets.token_hex(16),
            "read_only": config.TRANSIP_READ_ONLY,
            "expiration_time": "30 minutes",
            "label": f"homelab-proxy-{int(time.time())}",
            # token mag vanaf elk IP gebruikt worden (thuis-IP is dynamisch)
            "global_key": True,
        }).encode()
        async with httpx.AsyncClient(timeout=20) as c:
            r = await c.post(f"{config.TRANSIP_API}/auth", content=body,
                             headers={"Content-Type": "application/json", "Signature": self.sign(body)})
        if r.status_code != 201 and r.status_code != 200:
            raise TransIPError(f"TransIP-auth mislukt ({r.status_code}): {_err(r)}")
        self._token = r.json()["token"]
        self._token_exp = time.time() + 30 * 60
        return self._token

    async def _req(self, method: str, path: str, payload: dict | None = None) -> dict:
        if method != "GET" and config.TRANSIP_READ_ONLY:
            raise TransIPError("TransIP staat in read-only modus (TRANSIP_READ_ONLY=true)")
        token = await self._get_token()
        async with httpx.AsyncClient(timeout=30) as c:
            r = await c.request(method, f"{config.TRANSIP_API}{path}",
                                headers={"Authorization": f"Bearer {token}"},
                                json=payload)
        if r.status_code == 401:
            self._token = None
        if r.status_code >= 400:
            raise TransIPError(f"TransIP {method} {path} → {r.status_code}: {_err(r)}")
        return r.json() if r.content else {}

    # ---------- domeinen / DNS ----------
    async def list_domains(self) -> list[str]:
        data = await self._req("GET", "/domains")
        return sorted(d["name"] for d in data.get("domains", []))

    async def list_dns(self, domain: str) -> list[dict]:
        data = await self._req("GET", f"/domains/{domain}/dns")
        return data.get("dnsEntries", [])

    async def add_dns(self, domain: str, name: str, rtype: str, content: str, ttl: int = 300):
        await self._req("POST", f"/domains/{domain}/dns",
                        {"dnsEntry": {"name": name, "expire": ttl, "type": rtype, "content": content}})

    async def update_dns(self, domain: str, name: str, rtype: str, content: str, ttl: int = 300):
        # PATCH werkt alleen als er precies één record met deze naam+type is
        await self._req("PATCH", f"/domains/{domain}/dns",
                        {"dnsEntry": {"name": name, "expire": ttl, "type": rtype, "content": content}})

    async def delete_dns(self, domain: str, name: str, rtype: str, content: str, ttl: int):
        try:
            await self._req("DELETE", f"/domains/{domain}/dns",
                            {"dnsEntry": {"name": name, "expire": ttl, "type": rtype, "content": content}})
        except TransIPError as e:   # zeg erbij welk record het was: TransIP noemt vaak een ander record in de zone
            raise TransIPError(f"verwijderen van {rtype} {_fq(name, domain)} ({content}) mislukt: {e}") from None

    async def ensure_record(self, domain: str, name: str, ip: str, ttl: int = 300) -> str:
        """Zorgt dat name.domain een A-record naar ip heeft. Geeft terug wat er gebeurde."""
        entries = await self.list_dns(domain)
        same = [e for e in entries if e["name"] == name and e["type"] == "A"]
        cname = [e for e in entries if e["name"] == name and e["type"] == "CNAME"]
        if cname:
            return f"overgeslagen: {_fq(name, domain)} heeft al een CNAME"
        if len(same) == 1 and same[0]["content"] == ip:
            return "ok"
        if len(same) == 0:
            await self.add_dns(domain, name, "A", ip, ttl)
            return f"aangemaakt: {_fq(name, domain)} → {ip}"
        if len(same) == 1:
            await self.update_dns(domain, name, "A", ip, ttl)
            return f"bijgewerkt: {_fq(name, domain)} {same[0]['content']} → {ip}"
        # meerdere A-records: opruimen en één goede overhouden
        for e in same:
            await self.delete_dns(domain, e["name"], "A", e["content"], e["expire"])
        await self.add_dns(domain, name, "A", ip, ttl)
        return f"vervangen ({len(same)} records): {_fq(name, domain)} → {ip}"

    async def remove_record(self, domain: str, name: str) -> str:
        entries = await self.list_dns(domain)
        removed = 0
        for e in entries:
            if e["name"] == name and e["type"] == "A":
                await self.delete_dns(domain, e["name"], "A", e["content"], e["expire"])
                removed += 1
        return f"verwijderd: {removed}× A {_fq(name, domain)}" if removed else "geen record"


def _err(r: httpx.Response) -> str:
    try:
        return r.json().get("error", r.text)
    except Exception:
        return r.text[:200]


client = TransIP()


async def public_ip() -> str:
    import os
    fixed = os.environ.get("PUBLIC_IP", "").strip()
    if fixed:  # vast IP opgegeven in .env
        return fixed
    errors = []
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://ipv4.icanhazip.com"):
        try:
            async with httpx.AsyncClient(timeout=10) as c:
                r = await c.get(url)
            ip = r.text.strip()
            if r.status_code == 200 and ip.count(".") == 3:
                return ip
        except Exception as e:  # noqa: BLE001
            errors.append(str(e))
    raise TransIPError("Kon publiek IP niet bepalen: " + "; ".join(errors))
