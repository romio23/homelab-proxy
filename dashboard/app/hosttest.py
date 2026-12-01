"""Verbindingstest per host: rechtstreeks naar het doel en via Traefik, gewone HTTP en WebSocket.

Werkt met ruwe HTTP/1.1 over een socket, zodat we precies zien wat er terugkomt
(ook een 101 Switching Protocols, waar gewone HTTP-clients niet mee overweg kunnen)."""
import asyncio
import base64
import os
import ssl
import time

TRAEFIK_HOST = os.environ.get("TRAEFIK_HOST", "traefik")
TRAEFIK_PORT = int(os.environ.get("TRAEFIK_HTTPS_PORT", "443"))
TIMEOUT = 6


def _ctx(alpn_http1: bool = True) -> ssl.SSLContext:
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE      # self-signed doelen en staging-certificaten zijn hier prima
    if alpn_http1:
        c.set_alpn_protocols(["http/1.1"])
    return c


async def _raw(host: str, port: int, tls: bool, sni: str | None, request: bytes) -> dict:
    t0 = time.monotonic()
    try:
        r, w = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=_ctx() if tls else None,
                                    server_hostname=(sni or host) if tls else None), TIMEOUT)
    except asyncio.TimeoutError:
        return {"ok": False, "error": f"Geen verbinding met {host}:{port} (time-out)"}
    except ssl.SSLError as e:
        return {"ok": False, "error": f"TLS-fout met {host}:{port}: {e.reason or e}"}
    except OSError as e:
        return {"ok": False, "error": f"Geen verbinding met {host}:{port}: {e.strerror or e}"}
    try:
        w.write(request)
        await w.drain()
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 65536:
            chunk = await asyncio.wait_for(r.read(4096), TIMEOUT)
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        # Een beetje body erbij: daar staat bij fouten de echte melding (bijv. van Home Assistant)
        try:
            more = await asyncio.wait_for(r.read(600), 1.0)
            body += more
        except asyncio.TimeoutError:
            pass
    except asyncio.TimeoutError:
        return {"ok": False, "error": "Verbinding gemaakt, maar geen antwoord (time-out)"}
    except OSError as e:
        return {"ok": False, "error": f"Verbinding verbroken: {e}"}
    finally:
        w.close()
    lines = head.decode("latin-1").split("\r\n")
    if not lines or not lines[0].startswith("HTTP/"):
        return {"ok": False, "error": "Onverwacht antwoord (geen HTTP)"}
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        return {"ok": False, "error": "Onleesbaar antwoord"}
    headers = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        headers[k.strip().lower()] = v.strip()
    text = body.decode("utf-8", "replace")
    # Bij een WebSocket staan er frame-bytes voor de tekst; alleen leesbare tekens tonen
    text = "".join(ch for ch in text if ch.isprintable() or ch in "\n ").strip()
    return {"ok": True, "status": status, "headers": headers, "body": text[:300],
            "ms": int((time.monotonic() - t0) * 1000)}


def _req(method: str, host_header: str, path: str, ws: bool) -> bytes:
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host_header}", "User-Agent: homelab-proxy-test",
             "Accept: */*"]
    if ws:
        key = base64.b64encode(os.urandom(16)).decode()
        lines += ["Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13",
                  f"Sec-WebSocket-Key: {key}", f"Origin: https://{host_header.split(':')[0]}"]
    else:
        lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def _summary(res: dict, ws: bool) -> tuple[str, str]:
    """(niveau, korte uitleg) voor één resultaat."""
    if not res.get("ok"):
        return "bad", res.get("error", "mislukt")
    st, h, body = res["status"], res["headers"], res.get("body", "")
    loc = h.get("location", "")
    if st == 101:
        # WebSocket-frame: lengte- en opcode-bytes vóór de tekst weglaten
        i = min([x for x in (body.find("{"), body.find("[")) if x >= 0], default=-1)
        body = body[i:] if i >= 0 else ""
    elif body.startswith(str(st)):
        body = body[len(str(st)):].lstrip(" :")
    if ws:
        if st == 101:
            return "ok", f"101 Switching Protocols — WebSocket werkt{' (' + body[:60] + ')' if body else ''}"
        if st in (301, 302, 303, 307, 401) and ("auth" in loc or "authelia" in loc or st == 401):
            return "warn", f"{st}: doorgestuurd naar het MFA-inlogportaal"
        return "bad", f"{st}{': ' + body[:120] if body else ''}"
    if st in (301, 302, 303, 307, 308):
        if "auth" in loc:
            return "warn", f"{st}: doorgestuurd naar het MFA-inlogportaal"
        return "ok", f"{st}: doorverwijzing naar {loc[:80]}"
    if st == 401:
        return "warn", "401: inloggen vereist"
    if st == 403:
        return "bad", f"403: geweigerd{' — ' + body[:100] if body else ''}"
    if st >= 500:
        return "bad", f"{st}{': ' + body[:100] if body else ''}"
    if st >= 400:
        return "bad", f"{st}{': ' + body[:120] if body else ''}"
    return "ok", f"{st} OK"


def _is_ha(results: dict) -> bool:
    for r in results.values():
        h = r.get("headers") or {}
        b = (r.get("body") or "")
        if "aiohttp" in h.get("server", "").lower() or "ha_version" in b or "home assistant" in b.lower():
            return True
    return False


async def run(host: dict, path: str | None = None, ws_path: str | None = None) -> dict:
    scheme, target, port = host["target_scheme"], host["target_host"], int(host["target_port"])
    fqdn = host["fqdn"]
    is_ha_port = port == 8123
    path = path or "/"
    ws_path = ws_path or ("/api/websocket" if is_ha_port else None)
    tls = scheme == "https"
    target_hh = f"{target}:{port}"

    jobs = {
        "direct_http": _raw(target, port, tls, None, _req("GET", target_hh, path, False)),
        "traefik_http": _raw(TRAEFIK_HOST, TRAEFIK_PORT, True, fqdn, _req("GET", fqdn, path, False)),
    }
    if ws_path:
        jobs["direct_ws"] = _raw(target, port, tls, None, _req("GET", target_hh, ws_path, True))
        jobs["traefik_ws"] = _raw(TRAEFIK_HOST, TRAEFIK_PORT, True, fqdn, _req("GET", fqdn, ws_path, True))
    if not host.get("enabled"):
        jobs.pop("traefik_http", None)
        jobs.pop("traefik_ws", None)
    names = list(jobs)
    out = dict(zip(names, await asyncio.gather(*jobs.values())))

    steps = []
    labels = {"direct_http": ("Rechtstreeks naar het doel", f"{scheme}://{target_hh}{path}"),
              "traefik_http": ("Via Traefik", f"https://{fqdn}{path}"),
              "direct_ws": ("WebSocket rechtstreeks", f"{'wss' if tls else 'ws'}://{target_hh}{ws_path}"),
              "traefik_ws": ("WebSocket via Traefik", f"wss://{fqdn}{ws_path}")}
    expose = host.get("expose") or "direct"
    restricted = expose in ("cf_proxy", "cf_tunnel")
    expected = []
    for k in ("direct_http", "traefik_http", "direct_ws", "traefik_ws"):
        if k in out:
            lvl, msg = _summary(out[k], k.endswith("_ws"))
            r = out[k]
            # Cloudflare-/tunnelhosts accepteren alleen verkeer van Cloudflare en je LAN. De test komt uit het
            # Docker-netwerk, dus een gewone 403 van Traefik is hier het bewijs dat die beperking werkt.
            if (restricted and k.startswith("traefik") and r.get("ok") and r.get("status") == 403
                    and "Toegang geweigerd" not in (r.get("body") or "")):
                lvl = "info"
                msg = ("403: verwacht. Deze host accepteert alleen verkeer via "
                       + ("Cloudflare" if expose == "cf_proxy" else "de tunnel") + " en je LAN; de test komt van de proxy zelf")
                expected.append(k)
            steps.append({"key": k, "label": labels[k][0], "url": labels[k][1], "level": lvl, "message": msg,
                          "ms": out[k].get("ms")})

    ha = is_ha_port or _is_ha(out)
    lv = {s["key"]: s["level"] for s in steps}
    st = {k: (v.get("status") if v.get("ok") else None) for k, v in out.items()}
    advice = []
    if lv.get("direct_http") == "bad" and not out["direct_http"].get("ok"):
        advice.append("Het doel zelf is niet bereikbaar vanaf de proxy. Controleer IP-adres, poort en http/https, "
                      "en of de app draait.")
    elif not host.get("enabled"):
        advice.append("De host staat uit, dus de test via Traefik is overgeslagen.")
    else:
        if ha and st.get("direct_http") and st["direct_http"] < 400 and st.get("traefik_http") == 400:
            advice.append("Home Assistant weigert verzoeken via de proxy (400). HA vertrouwt de proxy nog niet: "
                          "zet het blok hieronder in configuration.yaml en herstart Home Assistant volledig.")
        elif ha and lv.get("traefik_ws") == "bad" and st.get("traefik_ws") == 400 and lv.get("direct_ws") == "ok":
            advice.append("De WebSocket werkt rechtstreeks maar niet via de proxy. Meestal vertrouwt HA de proxy "
                          "nog niet (trusted_proxies), zie hieronder.")
        if "warn" in (lv.get("traefik_http"), lv.get("traefik_ws")) and host.get("mfa"):
            advice.append("MFA staat aan voor deze host. De test komt niet van je LAN en wordt daarom naar het "
                          "inlogportaal gestuurd." + (" Voor Home Assistant raden we MFA uit aan: de HA-app op je "
                                                       "telefoon kan niet met het inlogportaal overweg." if ha else ""))
        if lv.get("traefik_http") == "bad" and st.get("traefik_http") in (404,):
            advice.append("Traefik kent deze hostnaam (nog) niet. Wacht een paar seconden na opslaan en test opnieuw.")
        if lv.get("traefik_http") == "bad" and st.get("traefik_http") in (502, 503, 504):
            advice.append("Traefik bereikt het doel niet. Kies het juiste protocol (http/https) en controleer of "
                          "een firewall op het doel de proxy blokkeert.")
        if expected:
            via = "Cloudflare" if expose == "cf_proxy" else "de Cloudflare-tunnel"
            advice.append(f"De 403 via Traefik is normaal: deze host is alleen bereikbaar via {via} en vanaf je LAN. "
                          "De test kan dat niet nabootsen. Controleer de site zelf in je browser of via je telefoon "
                          "(mobiel netwerk).")
        if not expected and all(s["level"] == "ok" for s in steps):
            advice.append("Alles werkt vanaf de proxy. Gaat het in je browser toch mis, probeer dan een privévenster "
                          "(oude cache) of kijk in het log van de app." if ws_path else
                          "Alles werkt vanaf de proxy.")
    return {"steps": steps, "advice": advice, "home_assistant": ha}
