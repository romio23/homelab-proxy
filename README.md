# Homelab Proxy

**Versie 1.5.3.** Het versienummer staat in het dashboard (zijbalk en pagina *Systeem*) en het
installatiescript toont bij een update "versie X → Y". Wijzigingen per versie: zie [Wat is er nieuw](#wat-is-er-nieuw).

Reverse proxy voor je homelab: **Traefik** doet het proxy-werk en haalt Let's Encrypt-certificaten
(ook wildcards) op via de **TransIP DNS-challenge**. Een eigen **dashboard** regelt de rest:

- meerdere domeinen, per domein een wildcard-certificaat (`*.domein` + `domein`)
- containers en VM's uit je Proxmox-cluster en losse nodes ophalen en met één knop extern beschikbaar maken
- doel-IP automatisch bijwerken als een container een ander IP krijgt
- **DNS-records bij TransIP automatisch bijhouden** (A-record per gepubliceerde host) en je publieke IP volgen (DDNS)
- per host optioneel een login (basic-auth) en/of IP-allowlist
- overzicht van bereikbaarheid, certificaten met vervaldatum, Traefik-routers en een logboek
- waarschuwing als je iets gevoeligs wilt publiceren (Proxmox 8006, DSM 5000/5001, Winbox, SSH…)

```
Internet ─► MikroTik (80/443) ─► LXC homelab-proxy (Docker)
                                  ├─ traefik      :80 :443   (+ :8081 eigen dashboard, alleen op de LXC zelf)
                                  └─ dashboard    :8080      (LAN)
                                       ├─ Proxmox API  → containers/VM's + IP's
                                       ├─ TransIP API  → DNS-records
                                       └─ schrijft traefik/dynamic/managed.yml
```

---

## 1. TransIP API-sleutel

1. Log in op het TransIP-controlepaneel → **Account → API**.
2. Zet de API **aan** en maak een **key pair** aan. Kopieer de private key (je ziet hem maar één keer).
3. **IP-whitelist:** zet *"Alleen whitelisted IP-adressen accepteren"* **uit** voor deze sleutel.
   Het dashboard vraagt een token aan dat vanaf elk IP werkt. Voor Traefik is dat niet gegarandeerd,
   dus met de whitelist aan kunnen certificaatvernieuwingen mislukken zodra je thuis-IP verandert.
   Heb je een vast IP? Dan kun je de whitelist aan laten met alleen dat adres.

## 2. Proxmox API-token (per cluster of losse node)

Op een Proxmox-node in de shell:

```bash
pveum user add proxy@pve --comment "Homelab Proxy dashboard"
pveum acl modify / --users proxy@pve --roles PVEAuditor
pveum user token add proxy@pve dashboard --privsep 0      # noteer het secret!
```

IP-adressen van **VM's** komen via de qemu-guest-agent en vragen een extra recht:

```bash
# Proxmox VE 8
pveum role add ProxyAgent --privs "VM.Monitor"
# Proxmox VE 9
pveum role add ProxyAgent --privs "VM.GuestAgent.Audit"

pveum acl modify /vms --users proxy@pve --roles ProxyAgent
```

LXC-IP's werken met alleen PVEAuditor. In het dashboard vul je in:
URL `https://192.168.2.90:8006`, token-ID `proxy@pve!dashboard` en het secret.

## Snelle installatie (één commando)

Draai op een Proxmox-node (als root, niet in een container):

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/romio23/homelab-proxy/main/scripts/homelab-proxy.sh)"
```

De installer vraagt via menu's naar container-ID, IP, storage, TransIP-login en het pad naar je key-bestand.
Daarna maakt hij de LXC aan, installeert Docker en start de stack. Bijwerken gaat met
`... -- update 150`. Zonder GitHub kan het ook: `SOURCE=/root/homelab-proxy.zip bash homelab-proxy.sh`.

De stappen hieronder zijn de handmatige route.

## 3. LXC aanmaken

Kopieer de map naar een Proxmox-node en draai (pas IP en storage aan):

```bash
bash scripts/create-lxc.sh 150 192.168.2.150/24 192.168.2.1 local-lvm vmbr0
```

Dat maakt een unprivileged Debian-container met `nesting` en `keyctl` aan (nodig voor Docker) en installeert Docker.
Liever zelf? Maak een Debian 12/13-LXC met *Options → Features → nesting + keyctl* aan en installeer Docker.

## 4. Installeren in de LXC

```bash
scp -r homelab-proxy root@192.168.2.150:/opt/
ssh root@192.168.2.150
cd /opt/homelab-proxy
nano secrets/transip.key        # private key plakken
bash scripts/install.sh         # maakt .env aan met een willekeurig admin-wachtwoord
nano .env                       # ACME_EMAIL en TRANSIP_LOGIN invullen
bash scripts/install.sh         # start de stack
```

> **Tip:** zet eerst `ACME_CASERVER` op de **staging**-URL (staat in `.env`). Werkt alles, dan zet je hem terug,
> verwijder je `traefik/letsencrypt/acme.json` en herstart je met `docker compose restart traefik`.
> Zo loop je niet tegen de rate limits van Let's Encrypt aan.

## 5. MikroTik: poorten doorsturen

Vervang `ether1` door je WAN-interface (of gebruik `in-interface-list=WAN`):

```
/ip firewall nat add chain=dstnat in-interface=ether1 protocol=tcp dst-port=80,443 \
    action=dst-nat to-addresses=192.168.2.150 comment="homelab-proxy"
```

Forward **nooit** 8080 of 8081: dat zijn de dashboards. Het Traefik-dashboard (8081) heeft geen inlog en luistert daarom standaard alleen op `127.0.0.1` van de LXC; open het van je eigen computer met `ssh -L 8081:127.0.0.1:8081 root@<ip-van-de-lxc>` en ga dan naar http://localhost:8081, of zet `TRAEFIK_DASHBOARD_BIND=<LAN-ip>` in `.env`.

## 6. Pi-hole: intern direct naar de proxy

Zet voor elke gepubliceerde hostnaam een *Local DNS record* naar de proxy (bijv. `modelarr.example.nl → 192.168.2.150`).
Thuis gebruik je dan hetzelfde adres met een geldig certificaat, zonder hairpin-NAT.
Traefik gebruikt voor de certificaat-check bewust 1.1.1.1/8.8.8.8, zodat Pi-hole daar niet tussen zit.

## 7. Gebruik

1. **Domeinen & DNS → Domein toevoegen.** Kies je domeinen uit je TransIP-account. Traefik vraagt direct het wildcard-certificaat aan; dat duurt een paar minuten door DNS-propagatie.
2. **Proxmox → Proxmox koppelen.** Doe dit voor elke cluster en elke losse node.
3. **Proxmox → Extern beschikbaar maken** bij een container. Kies subdomein en poort, en eventueel een login of IP-filter.
4. Het dashboard schrijft de Traefik-config, maakt het A-record bij TransIP aan en houdt alles daarna bij.

### Poort van de app

Bij **Extern beschikbaar maken** scant het dashboard de container direct op bekende webpoorten (zo'n 80 stuks,
zoals 3000, 5000, 7878, 8000, 8096, 8123, 8989 en 32400). Het kijkt ook of een poort http of https spreekt, en leest
de paginatitel uit. Het eerste resultaat wordt ingevuld; met de knoppen kies je een ander.

Draait je app op een ongebruikelijke poort, geef de container in Proxmox dan een tag: `port-1234`, of `https-1234`
voor een https-app. Zo'n tag gaat altijd voor op de scan. Je kunt de poort natuurlijk ook gewoon zelf invullen.

### Hoe het DNS-beheer werkt

- Het dashboard beheert **alleen A-records die het zelf heeft aangemaakt** voor gepubliceerde hosts. Bestaande records (mail, MX, TXT, andere A-records) blijven ongemoeid.
- Verwijder je een host, dan ruimt het dashboard ook zijn A-record op.
- Bestaat er al een **CNAME** met dezelfde naam, dan slaat het dashboard die over en meldt dat in het logboek.
- Publiceer je het **domein zelf** (`@`), dan wordt het bestaande A-record van het domein naar je publieke IP gezet. Let op als `example.nl` nu ergens anders naartoe wijst.
- Het dashboard controleert elke 5 minuten je publieke IP en werkt de records bij als dat veranderd is. Een vast IP zet je in `PUBLIC_IP`.
- `TRANSIP_READ_ONLY=true` laat het dashboard alleen lezen. Handig om eerst rustig te kijken.

### Eigen Traefik-regels

`traefik/dynamic/managed.yml` wordt steeds opnieuw gegenereerd. Eigen routers of middlewares zet je in een
**ander** bestand in die map (bijv. `custom.yml`); Traefik laadt alles in de map.

## Cloudflare (optioneel, per host te kiezen)

Per **domein** kies je waar de DNS staat: TransIP of Cloudflare. Per **host** kies je hoe hij bereikbaar is:

| Modus | DNS-record | Wat gebeurt er | Poort 443 op router |
|---|---|---|---|
| **Direct** | A → publiek IP (grijs wolkje bij Cloudflare) | Zoals voorheen | open |
| **Cloudflare-proxy** | A → publiek IP, *proxied* (oranje) | IP verborgen, DDoS + WAF. Traefik accepteert deze host alleen van Cloudflare-servers en je LAN | open |
| **Cloudflare Tunnel** | CNAME → `<tunnel-id>.cfargotunnel.com` | cloudflared maakt een uitgaande verbinding. Traefik accepteert deze host alleen van cloudflared en je LAN | **dicht mag** |

Bij proxy en tunnel kun je per host **Cloudflare Access** aanzetten: bezoekers loggen eerst in met een
eenmalige code per e-mail. Wie erin mag, stel je in op de pagina **Cloudflare** in het dashboard.

### 1. Domein naar Cloudflare

1. Maak een (gratis) Cloudflare-account en voeg je domein toe (*Add a site*, Free-plan).
2. Cloudflare toont twee nameservers. Zet die bij **TransIP → Domein → Nameservers** in plaats van die van TransIP.
3. Wacht tot Cloudflare de zone als *Active* toont (meestal binnen een uur).
4. Controleer of je bestaande records (mail, MX, TXT) goed zijn overgenomen.

### 2. API-token

Cloudflare → *My Profile → API Tokens → Create Token → Custom token*, met deze rechten:

- Zone → **Zone: Read**
- Zone → **DNS: Edit**
- Zone → **Zone Settings: Edit** (om SSL/TLS op *Full (strict)* te zetten)
- Account → **Cloudflare Tunnel: Edit**
- Account → **Access: Apps and Policies: Edit**

Kies bij *Zone Resources* je domeinen. Traefik gebruikt hetzelfde token voor de certificaten.

### 3. Tunnel aanmaken

1. Cloudflare → *Zero Trust* (de eerste keer maak je een gratis team aan).
2. *Networks → Tunnels → Create a tunnel → Cloudflared*, en geef hem een naam.
3. Kopieer het **token** uit het installatiecommando (de lange tekst na `--token`). Je hoeft cloudflared niet zelf te installeren, dat zit in de stack.
4. Routes (*Public hostnames*) hoef je niet in te stellen: het dashboard doet dat.

### 4. Tokens instellen

Op de Proxmox-node:

```bash
bash homelab-proxy.sh cloudflare 112        # 112 = ID van je container
```

Of met de hand in `/opt/homelab-proxy/.env`:

```
CF_API_TOKEN=...
CF_TUNNEL_TOKEN=...
COMPOSE_PROFILES=cloudflare
```

Daarna draai je `docker compose up -d`. In het dashboard zet je het domein onder **Domeinen → Opties** op *Cloudflare*,
en kies je per host bij **Bereikbaar via** de gewenste modus.

### Goed om te weten

- **Bestaande records:** het dashboard markeert zijn eigen DNS-records (comment `managed-by:homelab-proxy`) en raakt records zonder die markering nooit aan.
- **Alleen tunnel en/of proxy?** Dan kun je bij alleen tunnel-hosts de port-forward van 80/443 op de MikroTik weghalen. Gebruik je de proxy-modus, forward dan alleen 443 voor de [Cloudflare-IP's](https://www.cloudflare.com/ips/).
- **Uploads:** het gratis Cloudflare-plan laat uploads tot ongeveer 100 MB door. Grote uploads (bijv. Modelarr) zet je op *Direct*.
- **Videostreaming:** Plex en Jellyfin horen volgens Cloudflare's voorwaarden niet via de proxy of tunnel. Zet ze op *Direct*.
- **Thuis:** met Pi-hole-records naar de proxy werkt alles thuis direct, ook tunnel-hosts. Het LAN is toegestaan, en Cloudflare Access geldt dan niet.

## Inloggen met MFA (Authelia)

Per host kun je **Inloggen met MFA** aanzetten. Bezoekers loggen dan eerst in op een portaal met hun wachtwoord
plus een **authenticator-app** (TOTP) of een **passkey/YubiKey**. Pas daarna zien ze de app. Dit werkt bij alle
drie de manieren van bereikbaar maken (Direct, Cloudflare-proxy en Tunnel), en ook voor TransIP-domeinen.

```
bezoeker ─► Traefik ─► vertrouwd LAN? ──ja──► app
                          │ nee
                          ├─ pad zonder MFA (bijv. /api)? ──► app
                          └─► Authelia: ingelogd met 2FA? ──ja──► app
                                         └─ nee ─► auth.<domein> (inlogportaal)
```

### Instellen

1. Ga in het dashboard naar **MFA-login → + Gebruiker** en maak je account aan (wachtwoord van minimaal 10 tekens).
2. Vul onder **Mail (SMTP)** je mailserver in en klik op *Testmail versturen*. Zonder SMTP staan de bevestigingscodes onder **Meldingen**.
3. Bewerk een host en vink **Inloggen met MFA** aan. Het dashboard maakt dan automatisch het portaal `auth.<domein>` aan, inclusief DNS en certificaat.
4. Open de host van buitenaf (bijv. op je telefoon via 4G). Je komt op het portaal, logt in, bevestigt met de code uit je mail en koppelt je authenticator-app of passkey.

### Vertrouwd LAN

Vanaf de netwerken onder **Vertrouwd LAN** (standaard `192.168.2.0/24`) is geen login nodig. Gast- en IoT-netwerk vallen
daar bewust buiten. Traefik kijkt naar het echte verbindingsadres, niet naar headers. Iemand van buiten kan zich dus niet als LAN voordoen.

- **Uitzondering:** het router-IP (`192.168.2.1/32`). Verkeer dat via hairpin-NAT terugkomt, lijkt van de router te komen, en kan ook van het gastnetwerk afkomstig zijn.
- **Thuis zonder login werkt alleen als de naam lokaal naar de proxy wijst.** Anders gaat je verkeer via Cloudflare en ziet de proxy je publieke IP. Op de MikroTik zet je dat zo:

```
/ip dns static add regexp=".*\\.example\\.org\$" address=192.168.2.12
/ip dns static add name=example.org address=192.168.2.12
```

### Inlogactiviteit

Op **MFA-login → Inlogactiviteit** zie je wat er bij het inloggen gebeurt. Het dashboard combineert daarvoor de
database van Authelia met zijn log (`authelia/authelia.log`, dat automatisch begrensd wordt tot ±5 MB):

- **Inlogpogingen:** wachtwoord of tweede factor goed of fout, onbekende gebruikersnamen, en pogingen tijdens een blokkade.
- **Bevestigingscodes:** wanneer aangemaakt, hoe lang geldig, en of ze gebruikt, verlopen of nooit aangekomen zijn. Bij dat laatste staat de foutmelding van de mailserver erbij.
- **Fouten bij het invoeren van een code:** verlopen, onjuist (vaak omdat er al een nieuwere code was verstuurd), of te veel pogingen kort na elkaar. In dat laatste geval laat Authelia je enkele minuten wachten.
- **Blokkades** na te veel mislukte pogingen, met een knop **Deblokkeren**.
- Een **rode melding** zodra mail met codes niet meer aankomt.

De geldigheid van de mailcode (standaard 15 minuten, maximaal 60) stel je in bij **Sessie & beveiliging**.

### Goed om te weten

- **Reserve:** koppel zowel een authenticator-app als een passkey. Ben je beide kwijt? Klik dan thuis (LAN) in het dashboard op **2FA resetten** bij je gebruiker en koppel opnieuw.
- **Passkeys horen bij één domein.** Gebruik je MFA op meerdere domeinen, dan registreer je per domein een passkey. Een authenticator-app werkt overal.
- **Apps met een eigen telefoon- of desktop-app** (Home Assistant-app, Claude-connector naar HA, Jellyfin, Nextcloud-sync) werken niet achter het portaal. Zet MFA voor die host uit, of vul de API-paden in bij *Paden zonder MFA*.
- **Niet dubbel inloggen:** zet Cloudflare Access en MFA niet allebei aan. Het dashboard waarschuwt hiervoor.
- **De klok moet kloppen** voor app-codes. Controleer NTP op de Proxmox-node.
- **Back-up:** de gekoppelde factoren staan in `authelia/db.sqlite3`. `update.sh` en de installer nemen de map `authelia/` mee in de back-up.
- **Authelia draait altijd mee,** maar doet niets zolang er geen gebruiker én geen host met MFA is. Wijzig je instellingen, dan herstart het dashboard Authelia vanzelf. Daarvoor is geen Docker-socket nodig.

### SSO voor je apps (OpenID Connect)

Authelia is ook een inlogdienst voor apps met een knop "Inloggen met OpenID Connect" (Proxmox VE, Synology DSM, Nextcloud, Grafana en andere). Gebruikers, wachtwoorden en tweede factor zijn dezelfde als bij de MFA-hosts.

1. Ga naar **MFA-login → SSO-apps → + SSO-app**, kies het soort app, vul de redirect-URL in en kies het domein waarvan het inlogportaal (`auth.jouwdomein.nl`) de uitgever wordt.
2. Het dashboard toont de waarden die je in de app moet invullen (uitgever, client-ID, geheim). **Het geheim zie je maar één keer**; kwijt? Maak een nieuw geheim.
3. Bij toevoegen of wijzigen herstart Authelia een paar seconden. Eventuele inlogsessies blijven bestaan.

Goed om te weten: de app moet het inlogportaal kunnen bereiken (het adres `auth.jouwdomein.nl` moet ook vanaf de app-server naar de proxy wijzen). Voor Synology moet er een lokaal account met dezelfde gebruikersnaam bestaan; Proxmox kan gebruikers zelf aanmaken. De instellingen per app volgen de handleidingen van Authelia, maar zijn hier alleen getest tegen de gegenereerde configuratie, niet tegen elke app.

## Beveiliging: CrowdSec, blacklists en landblokkering

Op de pagina **Beveiliging** zet je een extra controle aan voor elk verzoek van buiten. De **gate** (een kleine
container) controleert, in deze volgorde:

1. **Vertrouwd LAN** en **Altijd toestaan** → altijd door.
2. **Altijd blokkeren** (eigen lijst).
3. **CrowdSec**: aanvallers die jouw eigen CrowdSec herkende, plus de gedeelde **community-blacklist**.
4. **Blacklists**: Spamhaus DROP en FireHOL level 1 (dagelijks bijgewerkt).
5. **Landblokkering**: bepaalde landen blokkeren, of alleen bepaalde landen toestaan.

Wie geblokkeerd wordt, krijgt een pagina "Toegang geweigerd" (403). In het dashboard zie je per blokkade het IP, het land, de host en de reden. Met **Deblokkeren** of **Toestaan** hef je een blokkade direct op.

### Hoe CrowdSec aanvallers herkent

Traefik schrijft zijn toegangslog als JSON naar `logs/access.log`. CrowdSec leest die en herkent onder andere
het afscannen van paden (`/wp-admin`, `/.env`, …), bekende CVE-aanvallen, gevaarlijke user-agents en brute-force.
Een herkende aanvaller wordt standaard 4 uur geblokkeerd.

- **Achter Cloudflare** ziet Traefik het **echte** bezoekers-IP: alleen Cloudflare en cloudflared worden vertrouwd om dat door te geven. Een aanvaller kan geen vals IP meesturen, en Cloudflare zelf wordt nooit geblokkeerd.
- **Community-blacklist:** je CrowdSec deelt aanvallen (IP + soort aanval) met CrowdSec en krijgt daarvoor hun gedeelde lijst terug. Wil je dat niet, zet *CrowdSec* dan uit op de pagina, of koppel de online API los (zie de documentatie van CrowdSec).

### Landblokkering

- **Deze landen blokkeren:** alles mag, behalve de gekozen landen.
- **Alleen deze landen:** alles geblokkeerd, behalve de gekozen landen. Dit is het strengst. Zet je eigen land erin, en denk aan vakanties in het buitenland.
- **Landendatabase:** GeoLite2, meegeleverd door CrowdSec. Is die er niet, dan haalt het dashboard *DB-IP Lite* op (IP Geolocation by [DB-IP](https://db-ip.com), CC BY 4.0).
- **Voorrang:** je vertrouwde LAN en "Altijd toestaan" gaan altijd voor.

### Goed om te weten

- **Standaard uit.** Na de update staat de beveiliging uit. Zet hem aan via de schakelaar op de pagina.
- **Uitzondering per host:** last van de beveiliging bij een host? Zet hem uit onder *Per host*, of in het venster van de host.
- **Gate down = sites onbereikbaar.** Traefik kan verzoeken dan niet controleren. De gate is daarom heel klein en start zichzelf automatisch opnieuw.
- **Melding "Docker verbergt het echte IP":** Docker geeft dan het interne adres door in plaats van dat van de bezoeker. Controleer of Docker in de LXC zijn eigen firewallregels kan zetten (`docker info` mag geen iptables-waarschuwingen geven).
- **Geheugen:** CrowdSec gebruikt ±150 MB. Geef de LXC liefst 1,5 GB RAM.

## Wat is er nieuw

| Versie | Wijzigingen |
| --- | --- |
| 1.6.2 | Het logboek loopt niet meer vol met dezelfde DNS-melding: "overgeslagen" (een record dat je zelf hebt gemaakt) en dezelfde DNS-fout worden één keer gelogd (opnieuw na 24 uur, fouten na 6 uur). Een mislukte verwijdering noemt nu het record dat het betreft. |
| 1.6.1 | De kaart *Containers* slaat de zelf gebouwde images (dashboard en gate) over in plaats van "register gaf geen antwoord" te tonen. |
| 1.6.0 | **Dashboard-login:** na 5 foute pogingen vanaf één adres (of 30 vanaf alle adressen samen) is inloggen 15 minuten geblokkeerd; uitloggen trekt de sessie echt in (ook een gekopieerde cookie werkt dan niet meer) en iedereen moet na deze update één keer opnieuw inloggen. **Traefik-dashboard (8081)** heeft geen inlog en luistert nu standaard alleen op `127.0.0.1` van de LXC (`TRAEFIK_DASHBOARD_BIND` in `.env` om het bewust op je LAN te zetten). **Herstellen** zet de regels `GITHUB_REPO`, `GITHUB_BRANCH` en `GITHUB_TOKEN` uit een back-up niet meer terug (daar komt de code van de volgende update vandaan en die draait als root), en een update weigert een ongeldige repository- of branchnaam. **Containers:** het dashboard controleert twee keer per dag (via de update-helper en de registers van Docker Hub, GitHub, Quay en Google) of Traefik, Authelia, CrowdSec en cloudflared een nieuwere image hebben, toont dat bij *Systeem → Containers* en stuurt een melding (aan te zetten bij Meldingen). De knop *Containers bijwerken* maakt eerst een back-up en haalt dan de nieuwste images op. Niets wordt vanzelf bijgewerkt. |
| 1.5.3 | De updateknop controleert na het bijwerken Docker's eigen healthcheck van het dashboard in plaats van een aanvraag vanaf de host (die een 403 kon geven en een onterechte foutmelding veroorzaakte). |
| 1.5.2 | *Nu controleren* ziet een nieuwe versie direct, zonder te wachten op de cache van GitHub. |
| 1.5.1 | De updateknop zegt *Geen update beschikbaar* als je al de nieuwste versie hebt, en weigert een oudere versie te installeren. |
| 1.5.0 | **Instellingen per host** (knop ⚙ bij een host): maximale uploadgrootte en het aantal aanvragen per seconde per bezoeker. Standaard blijft alles zoals het was (geen uploadlimiet, 100 aanvragen per seconde). |
| 1.4.0 | **Beveiliging:** nieuwe volgorde (status, landblokkering, blacklists, eigen lijsten, per host, IP opzoeken) en een nieuwe kaart **Statistieken**: geblokkeerde verzoeken per uur, per reden en per land, 7 dagen terug. |
| 1.3.0 | **Bereikbaarheidsgeschiedenis:** per host de uptime van de laatste 24 uur in het overzicht, met een 24-uurs-balk, uptime over 7 dagen en de laatste storingen (klik op het percentage). **Prowl** als meldingskanaal. **Privé GitHub-repo:** optioneel `GITHUB_TOKEN` voor installatie, updateknop en versiecontrole. |
| 1.2.0 | **Meldingen** (mail, ntfy, Telegram, Prowl of webhook bij storingen, aflopende certificaten, pieken in geblokkeerde verzoeken, nieuwe versies), **updatemelding en updateknop** in het dashboard, **back-ups maken, downloaden, uploaden en herstellen** in het dashboard. Landendatabase wordt nu altijd klaargezet. |
| 1.1.0 | **SSO-apps (OpenID Connect):** Authelia werkt nu ook als inlogdienst voor apps zoals Proxmox VE, Synology DSM, Nextcloud en Grafana (tabblad *SSO-apps* bij MFA-login, met instelwaarden per app). De knop *Test* toont een 403 bij Cloudflare- en tunnel-hosts nu als verwacht in plaats van als fout. |
| 1.0.0 | Eerste versie met versienummer. Traefik met TransIP- en Cloudflare-DNS, Let's Encrypt (wildcards), Proxmox-koppeling, poortdetectie, Cloudflare Tunnel/Access, MFA met Authelia, CrowdSec met landblokkering, installer vanaf GitHub of zip. Nieuw erbij: Home Assistant-sjabloon met `trusted_proxies`-blok, knop *Test* per host (HTTP en WebSocket, rechtstreeks en via Traefik), en een zelfgekozen dashboardwachtwoord wordt niet meer op het eindscherm getoond. |

Nieuwe versie? Verhoog `__version__` in `dashboard/app/version.py` en voeg een regel toe aan deze tabel.

## Meldingen, updates en back-ups (1.2.0)

**Meldingen** (menu *Meldingen*): kies een kanaal (e-mail via de SMTP-instellingen van MFA-login, ntfy, Telegram, Prowl of webhook) en waarover je bericht wilt. Een storing wordt pas gemeld als hij ongeveer drie minuten duurt, en daarna hoogstens eens per uur.

**Updates** (*Systeem → Updates*): het dashboard kijkt elke 6 uur of er een nieuwe versie op GitHub staat. De knop *Nu bijwerken* maakt eerst een back-up en werkt daarna bij. Dit werkt pas nadat je **één keer** via het node-commando naar 1.2.0 hebt bijgewerkt: dat installeert een klein hulpprogramma (systemd) in de LXC.

**Back-ups** (*Systeem → Back-ups*): dagelijks automatisch (standaard de laatste 7), of handmatig. Een back-up bevat hosts, instellingen, MFA-gebruikers, certificaten, `.env` en de TransIP-key, dus bewaar hem veilig. Je kunt hem downloaden, uploaden en herstellen. Zonder dashboard herstel je met:

```bash
cd /opt/homelab-proxy && bash scripts/self-update.sh restore backup-JJJJMMDD-UUMMSS.tgz
```

### Privé GitHub-repo

Staat de repo op privé, maak dan op GitHub een *fine-grained personal access token* aan met alleen **Contents: Read-only** op deze ene repo. Geef het token mee aan het node-script; het wordt bewaard als `GITHUB_TOKEN` in de `.env` in de container, zodat ook de updateknop en de versiecontrole in het dashboard blijven werken:

```bash
export GITHUB_TOKEN=github_pat_xxx
bash -c "$(curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" https://raw.githubusercontent.com/romio23/homelab-proxy/main/scripts/homelab-proxy.sh)" -- update 112
```

Zonder token blijft alles werken voor een publieke repo.

## Onderhoud

```bash
docker compose logs -f traefik      # certificaataanvragen volgen
docker compose logs -f dashboard
bash scripts/update.sh              # back-up maken + opnieuw bouwen/starten
```

Back-up: `data/` (database), `traefik/letsencrypt/acme.json` (certificaten) en `.env`.

## Problemen oplossen

| Symptoom | Oorzaak / oplossing |
|---|---|
| Certificaat blijft "nog geen cert" | `docker compose logs traefik` bekijken. Vaak: TransIP-key fout, IP-whitelist aan, of API niet ingeschakeld. |
| `TransIP-auth mislukt (403)` | API staat uit in het controlepaneel, of de whitelist blokkeert je IP. |
| Proxmox `401` | Token-ID moet `user@realm!tokennaam` zijn; met `--privsep 1` moet het token zelf ook rechten hebben. |
| VM zonder IP | qemu-guest-agent niet geïnstalleerd/aan, of het recht VM.Monitor / VM.GuestAgent.Audit ontbreekt. |
| Docker start niet in de LXC | Features `nesting=1,keyctl=1` aanzetten en de container herstarten. |
| Extern bereikbaar, thuis niet | Pi-hole-record ontbreekt of wijst niet naar de proxy. |
