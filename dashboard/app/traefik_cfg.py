"""Genereert Traefik dynamic config (file provider) uit de database."""
import os
import tempfile

import yaml

from . import authelia, config, db, security

MANAGED_FILE = "managed.yml"
CF_IPS: list[str] = list(config.CF_IPS_FALLBACK)   # wordt door de worker live bijgewerkt


def fqdn(sub: str, domain: str) -> str:
    return domain if sub in ("@", "") else f"{sub}.{domain}"


def _rid(h: dict) -> str:
    return f"h{h['id']}"


def resolver_for(provider: str) -> str:
    return config.CF_CERT_RESOLVER if provider == "cloudflare" else config.CERT_RESOLVER


def lan_nets() -> list[str]:
    """Vertrouwd LAN (instelbaar op de MFA-pagina), zonder het docker-subnet."""
    try:
        nets = authelia.trusted_lan()
    except authelia.MFAError:
        nets = []
    return config.without_docker(nets)


def _lan_rule(lan: list[str]) -> str:
    """Traefik-regel: verzoek komt rechtstreeks (niet via Cloudflare) uit het vertrouwde LAN.
    ClientIP kijkt naar het echte verbindingsadres, niet naar X-Forwarded-For: niet te vervalsen."""
    inc = " || ".join(f"ClientIP(`{n}`)" for n in lan)
    try:
        exc = authelia.trusted_exclude()
    except authelia.MFAError:
        exc = []
    rule = f"({inc})"
    if exc:
        rule += " && " + " && ".join(f"!ClientIP(`{n}`)" for n in exc)
    return rule


def build(cf_ips: list[str] | None = None) -> dict:
    cf_ips = cf_ips or config.CF_IPS_FALLBACK
    domains = db.query("SELECT * FROM domains ORDER BY name")
    hosts = db.query(
        "SELECT h.*, d.name AS domain, d.wildcard, d.dns_provider FROM hosts h "
        "JOIN domains d ON d.id=h.domain_id WHERE h.enabled=1 ORDER BY d.name, h.subdomain")

    routers, services, middlewares = {}, {}, {}
    transports = {"insecure-backend": {"insecureSkipVerify": True}}

    middlewares["secure-headers"] = {"headers": {
        "stsSeconds": 31536000,
        "stsIncludeSubdomains": True,
        "contentTypeNosniff": True,
        "browserXssFilter": True,
        "referrerPolicy": "strict-origin-when-cross-origin",
        "frameDeny": False,
        "customFrameOptionsValue": "SAMEORIGIN",
    }}
    middlewares["rate-limit"] = {"rateLimit": {"average": 100, "burst": 200}}

    lan = lan_nets()
    shield_on = security.get("sec_enabled") == "1"
    if shield_on:
        middlewares["shield"] = {"forwardAuth": {"address": f"{security.GATE_URL}/check",
                                                 "trustForwardHeader": True}}
    any_mfa = any(h.get("mfa") and not h.get("system") for h in hosts)
    if any_mfa:
        middlewares["authelia"] = {"forwardAuth": {
            "address": f"{authelia.INTERNAL}/api/authz/forward-auth",
            "trustForwardHeader": True,
            "authResponseHeaders": ["Remote-User", "Remote-Groups", "Remote-Email", "Remote-Name"],
        }}
    # Tunnel-hosts: alleen verkeer uit cloudflared (docker-netwerk) of het eigen LAN.
    # Zo kan niemand via je publieke IP om Cloudflare Access heen.
    tunnel_ip = f"{config.CF_TUNNEL_IP}/32"
    middlewares["only-tunnel"] = {"ipAllowList": {"sourceRange": [tunnel_ip] + lan}}
    # Proxy-hosts: alleen Cloudflare-servers of het eigen LAN.
    middlewares["only-cloudflare"] = {"ipAllowList": {"sourceRange": cf_ips + [tunnel_ip] + lan}}
    # Echte bezoekers-IP bepalen achter Cloudflare/cloudflared
    cf_strategy = {"excludedIPs": cf_ips + [tunnel_ip]}

    def tls_for(domain: str, wildcard: int, host: str, provider: str) -> dict:
        res = resolver_for(provider)
        if wildcard:
            return {"certResolver": res, "domains": [{"main": domain, "sans": [f"*.{domain}"]}]}
        return {"certResolver": res, "domains": [{"main": host}]}

    # Per domein een "cert-houder", zodat het wildcard-cert er altijd is, ook zonder hosts.
    for d in domains:
        if d["wildcard"]:
            key = "cert-" + d["name"].replace(".", "-")
            routers[key] = {
                "rule": f"Host(`{d['name']}`)",
                "entryPoints": ["websecure"],
                "service": "noop@internal",
                "priority": 1,
                "tls": tls_for(d["name"], 1, d["name"], d["dns_provider"]),
            }

    for h in hosts:
        rid = _rid(h)
        host = fqdn(h["subdomain"], h["domain"])
        mode = h.get("expose") or "direct"
        mws = ["secure-headers", "rate-limit"]
        if mode == "cf_tunnel":
            mws.insert(0, "only-tunnel")
        elif mode == "cf_proxy":
            mws.insert(0, "only-cloudflare")
        if shield_on and (h.get("shield", 1) or h.get("system")):
            mws.insert(1 if mode != "direct" else 0, "shield")
        if h.get("ip_allow"):
            allow = {"sourceRange": [s.strip() for s in h["ip_allow"].split(",") if s.strip()]}
            if mode != "direct":
                allow["ipStrategy"] = cf_strategy
            middlewares[f"{rid}-ip"] = {"ipAllowList": allow}
            mws.append(f"{rid}-ip")
        if h.get("auth_user") and h.get("auth_hash"):
            middlewares[f"{rid}-auth"] = {"basicAuth": {
                "users": [f"{h['auth_user']}:{h['auth_hash']}"], "removeHeader": True}}
            mws.append(f"{rid}-auth")

        rl = h.get("rate_limit")
        if rl is not None:                       # eigen limiet voor deze host (0 = geen limiet)
            mws.remove("rate-limit")
            if rl > 0:
                middlewares[f"{rid}-rate"] = {"rateLimit": {"average": rl, "burst": rl * 2}}
                mws.append(f"{rid}-rate")
        if h.get("max_upload_mb"):
            middlewares[f"{rid}-body"] = {"buffering": {"maxRequestBodyBytes": h["max_upload_mb"] * 1024 * 1024,
                                                        "memRequestBodyBytes": 2 * 1024 * 1024}}
            mws.append(f"{rid}-body")

        tls = tls_for(h["domain"], h["wildcard"], host, h["dns_provider"])
        if h.get("mfa") and not h.get("system"):
            # 1. Vanaf het vertrouwde LAN: geen MFA
            if lan:
                routers[f"{rid}-lan"] = {"rule": f"Host(`{host}`) && {_lan_rule(lan)}", "entryPoints": ["websecure"],
                                         "service": rid, "middlewares": list(mws), "priority": 120, "tls": tls}
            # 2. Paden zonder MFA (bijv. /api voor apps met een eigen token)
            paths = [p.strip() for p in (h.get("mfa_bypass") or "").split(",") if p.strip()]
            if paths:
                pr = " || ".join(f"PathPrefix(`{p}`)" for p in paths)
                routers[f"{rid}-open"] = {"rule": f"Host(`{host}`) && ({pr})", "entryPoints": ["websecure"],
                                          "service": rid, "middlewares": list(mws), "priority": 110, "tls": tls}
            # 3. Al het overige: eerst inloggen met MFA
            mws = mws + ["authelia"]
        routers[rid] = {
            "rule": f"Host(`{host}`)",
            "entryPoints": ["websecure"],
            "service": rid,
            "middlewares": mws,
            "priority": 100,
            "tls": tls,
        }
        svc = {"loadBalancer": {
            "servers": [{"url": f"{h['target_scheme']}://{h['target_host']}:{h['target_port']}"}],
            "passHostHeader": True,
        }}
        if h["target_scheme"] == "https":
            svc["loadBalancer"]["serversTransport"] = "insecure-backend"
        services[rid] = svc

    out = {"http": {"routers": routers, "middlewares": middlewares}}
    if services:
        out["http"]["services"] = services
    out["http"]["serversTransports"] = transports
    return out


def write_gate() -> None:
    """Instellingen voor de gate: welke netwerken LAN zijn en welke proxies (Cloudflare/cloudflared) we vertrouwen."""
    try:
        lan = authelia.trusted_lan()
    except authelia.MFAError:
        lan = []
    security.write_gate_config(lan, list(CF_IPS) + [f"{config.CF_TUNNEL_IP}/32"])


def write() -> str:
    """Schrijft managed.yml atomisch weg; Traefik pikt het automatisch op."""
    write_gate()
    config.DYNAMIC_DIR.mkdir(parents=True, exist_ok=True)
    data = build(CF_IPS)
    header = ("# AUTOMATISCH GEGENEREERD door het Homelab Proxy-dashboard — niet met de hand bewerken.\n"
              "# Eigen regels? Zet die in een ander bestand in deze map, bijv. custom.yml\n")
    text = header + yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    target = config.DYNAMIC_DIR / MANAGED_FILE
    if target.exists() and target.read_text() == text:
        return text
    fd, tmp = tempfile.mkstemp(dir=config.DYNAMIC_DIR, prefix=".managed-", suffix=".tmp")
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, target)
    return text


def read() -> str:
    p = config.DYNAMIC_DIR / MANAGED_FILE
    return p.read_text() if p.exists() else ""
