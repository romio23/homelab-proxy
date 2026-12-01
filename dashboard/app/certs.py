"""Leest de certificaten die Traefik in acme.json bewaart."""
import base64
import json
from datetime import datetime, timezone

from cryptography import x509

from . import config


def list_certs() -> dict:
    p = config.ACME_JSON
    if not p.exists():
        return {"available": False, "certs": [], "account": None}
    try:
        data = json.loads(p.read_text() or "{}")
    except (json.JSONDecodeError, PermissionError) as e:
        return {"available": False, "error": str(e), "certs": [], "account": None}

    now = datetime.now(timezone.utc)
    certs, account = [], None
    entries = []
    for resolver, res in data.items():          # transip, cloudflare, ...
        if not isinstance(res, dict):
            continue
        account = account or (res.get("Account") or {}).get("Email")
        entries += [(resolver, c) for c in res.get("Certificates") or []]
    for resolver, c in entries:
        dom = c.get("domain") or {}
        item = {"main": dom.get("main"), "sans": dom.get("sans") or [], "store": c.get("Store"),
                "resolver": resolver}
        try:
            pem = base64.b64decode(c["certificate"])
            cert = x509.load_pem_x509_certificate(pem)
            nb = cert.not_valid_before_utc
            na = cert.not_valid_after_utc
            item.update({
                "issuer": cert.issuer.rfc4514_string(),
                "not_before": nb.isoformat(),
                "not_after": na.isoformat(),
                "days_left": (na - now).days,
                "staging": "STAGING" in cert.issuer.rfc4514_string().upper()
                           or "(STAGING)" in cert.issuer.rfc4514_string(),
            })
        except Exception as e:  # noqa: BLE001
            item["error"] = f"kon certificaat niet lezen: {e}"
        certs.append(item)
    certs.sort(key=lambda x: x.get("main") or "")
    return {"available": True, "certs": certs, "account": account}


def covers(certs: list[dict], host: str) -> dict | None:
    """Welk certificaat dekt deze hostnaam?"""
    for c in certs:
        names = [c.get("main") or ""] + c.get("sans", [])
        for n in names:
            if n == host:
                return c
            if n.startswith("*.") and host.count(".") == n.count(".") and host.endswith(n[1:]):
                return c
    return None
