/* Homelab Proxy — dashboard UI (vanilla JS) */
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const S = { view: "hosts", domains: [], pve: [], timer: null, filter: "" };

/* ---------------- API ---------------- */
async function api(path, opts = {}) {
  const o = { headers: {}, ...opts };
  if (o.body && typeof o.body !== "string") { o.body = JSON.stringify(o.body); o.headers["Content-Type"] = "application/json"; }
  const r = await fetch(path, o);
  if (r.status === 401 && path !== "/api/login") { showLogin(); throw new Error("Niet ingelogd"); }
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) { const e = new Error((data && data.detail) || r.statusText); e.status = r.status; throw e; }
  return data;
}

function toast(msg, kind = "") {
  const t = document.createElement("div");
  t.className = `toast ${kind}`; t.textContent = msg;
  $("#toasts").appendChild(t);
  setTimeout(() => t.remove(), 5000);
}

const ago = (ts) => {
  if (!ts) return "nooit";
  const s = Math.round(Date.now() / 1000 - ts);
  if (s < 60) return `${s}s geleden`;
  if (s < 3600) return `${Math.round(s / 60)} min geleden`;
  return `${Math.round(s / 3600)} uur geleden`;
};
const fmtDate = (iso) => iso ? new Date(iso).toLocaleDateString("nl-NL", { day: "numeric", month: "short", year: "numeric" }) : "–";

function certBadge(c) {
  if (!c) return `<span class="badge warn">nog geen cert</span>`;
  if (c.error) return `<span class="badge bad">fout</span>`;
  const d = c.days_left;
  const kind = d < 7 ? "bad" : d < 20 ? "warn" : "ok";
  return `<span class="badge ${kind}">🔒 ${d} dagen</span>${c.staging ? ' <span class="badge warn">staging</span>' : ""}`;
}

/* ---------------- login ---------------- */
function showLogin() { $("#app").classList.add("hidden"); $("#login").classList.remove("hidden"); clearInterval(S.timer); }
function showApp() { $("#login").classList.add("hidden"); $("#app").classList.remove("hidden"); }

$("#loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    await api("/api/login", { method: "POST", body: { username: f.get("username"), password: f.get("password") } });
    $("#loginErr").textContent = ""; boot();
  } catch (err) { $("#loginErr").textContent = err.message; }
});
$("#logoutBtn").onclick = async () => { await api("/api/logout", { method: "POST" }); showLogin(); };

/* ---------------- modal ---------------- */
function openModal(title, html) {
  $("#modalTitle").textContent = title; $("#modalBody").innerHTML = html;
  $("#modal").classList.remove("hidden");
}
function closeModal() { $("#modal").classList.add("hidden"); $("#modalBody").innerHTML = ""; }
$("#modal").addEventListener("click", (e) => { if (e.target.id === "modal" || e.target.hasAttribute("data-close")) closeModal(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });

/* ---------------- navigatie ---------------- */
const TITLES = { hosts: "Proxy-hosts", proxmox: "Proxmox", certs: "Certificaten", domains: "Domeinen & DNS", cloudflare: "Cloudflare", mfa: "MFA-login", security: "Beveiliging", notify: "Meldingen", system: "Systeem", log: "Logboek" };
const VIA = { direct: ["Direct", ""], cf_proxy: ["CF-proxy", "warn"], cf_tunnel: ["CF-tunnel", "info"] };
$$("nav a").forEach((a) => a.addEventListener("click", () => go(a.dataset.view)));
function go(v) {
  S.view = v; location.hash = v;
  $$("nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === v));
  $("#viewTitle").textContent = TITLES[v]; $("#topActions").innerHTML = "";
  $("#view").innerHTML = `<div class="empty">Laden…</div>`;
  render();
}
async function render() {
  try { await VIEWS[S.view](); } catch (e) { if (e.message !== "Niet ingelogd") $("#view").innerHTML = `<div class="notice bad">${esc(e.message)}</div>`; }
}
function actions(html) { $("#topActions").innerHTML = html; }

/* ---------------- views ---------------- */
const VIEWS = {};

VIEWS.hosts = async () => {
  const o = await api("/api/overview");
  S.domains = await api("/api/domains");
  updateSide(o);
  actions(`<input class="filter" id="flt" placeholder="Zoeken…" value="${esc(S.filter)}">
           <button class="btn" id="syncDns">↻ DNS-sync</button>
           <button class="btn primary" id="addHost">+ Host toevoegen</button>`);
  $("#addHost").onclick = () => hostModal();
  $("#syncDns").onclick = syncDns;
  $("#flt").oninput = (e) => { S.filter = e.target.value; drawHosts(o); };

  const c = o.counts;
  let warn = "";
  if (o.cloudflare.needed && !o.cloudflare.configured) warn += `<div class="notice warn">Er zijn Cloudflare-domeinen, maar <code>CF_API_TOKEN</code> ontbreekt in .env.</div>`;
  if (o.transip.needed && !o.transip.configured) warn += `<div class="notice warn">TransIP is niet geconfigureerd: zet <code>TRANSIP_LOGIN</code> in .env en de private key in <code>secrets/transip.key</code>. Certificaten en DNS werken pas daarna.</div>`;
  if (o.transip.read_only) warn += `<div class="notice info">TransIP staat in <b>read-only</b> modus — het dashboard wijzigt geen DNS-records.</div>`;
  if (o.traefik_up === false) warn += `<div class="notice bad">Traefik reageert niet. Controleer <code>docker compose logs traefik</code>.</div>`;
  if (!S.domains.length) warn += `<div class="notice info">Begin bij <a onclick="go('domains')">Domeinen &amp; DNS</a>: voeg je domeinen toe. Daarna kun je hosts publiceren.</div>`;

  $("#view").innerHTML = `${warn}
    <div class="stats">
      <div class="stat"><div class="v">${c.enabled}<span class="sub"> / ${c.hosts}</span></div><div class="l">Actieve hosts</div></div>
      <div class="stat"><div class="v" style="color:${c.up === c.enabled ? "var(--ok)" : "var(--warn)"}">${c.up}</div><div class="l">Bereikbaar</div></div>
      <div class="stat"><div class="v">${c.domains}</div><div class="l">Domeinen</div></div>
      <div class="stat"><div class="v">${c.certs}</div><div class="l">Certificaten</div></div>
      <div class="stat"><div class="v" style="color:${c.expiring ? "var(--warn)" : "inherit"}">${c.expiring}</div><div class="l">Verloopt &lt; 20 dagen</div></div>
      <div class="stat"><div class="v" style="font-size:17px;padding-top:5px">${esc(o.public_ip || "–")}</div><div class="l">Publiek IP</div></div>
    </div>
    <div class="card"><div class="tablewrap" id="hostTable"></div></div>`;
  drawHosts(o);
};

function drawHosts(o) {
  const q = S.filter.toLowerCase();
  const hosts = o.hosts.filter((h) => !q || `${h.fqdn} ${h.target} ${h.pve_name || ""}`.toLowerCase().includes(q));
  if (!o.hosts.length) { $("#hostTable").innerHTML = `<div class="empty">Nog geen hosts gepubliceerd.<br><br><button class="btn primary" onclick="hostModal()">+ Host toevoegen</button> &nbsp; <button class="btn" onclick="go('proxmox')">Kies uit Proxmox</button></div>`; return; }
  $("#hostTable").innerHTML = `<table><thead><tr>
      <th></th><th>Hostnaam</th><th>Uptime 24u</th><th>Doel</th><th>Bron</th><th>Certificaat</th><th>Beveiliging</th><th></th></tr></thead><tbody>
    ${hosts.map((h) => {
      const up = h.health ? h.health.up : null;
      const sec = h.system ? `<span class="badge ok">MFA-portaal</span>` : [h.mfa ? `<span class="badge ok" title="${h.mfa_bypass ? "Zonder MFA: " + esc(h.mfa_bypass) : ""}">🔐 MFA</span>` : "", h.has_auth ? `<span class="badge info">login</span>` : "", h.ip_allow ? `<span class="badge info" title="${esc(h.ip_allow)}">IP-filter</span>` : ""].filter(Boolean).join(" ") || `<span class="sub">publiek</span>`;
      return `<tr class="${h.enabled ? "" : "off"}">
        <td><span class="dot ${up === null ? "" : up ? "ok" : "bad"}" title="${up === null ? "nog niet gecontroleerd" : up ? `bereikbaar (${h.health.ms} ms)` : "doel niet bereikbaar"}"></span></td>
        <td><a class="fqdn" href="https://${esc(h.fqdn)}" target="_blank" rel="noopener">${esc(h.fqdn)}</a>${h.enabled ? "" : ' <span class="badge">uit</span>'}<div class="sub"><span class="badge ${VIA[h.expose || "direct"][1]}">${VIA[h.expose || "direct"][0]}</span>${h.cf_access ? ' <span class="badge ok">CF Access</span>' : ""} · ${h.manage_dns ? "DNS automatisch" : "DNS handmatig"}</div></td>
        <td>${h.uptime24 == null ? '<span class="sub">–</span>' : `<a class="uptime ${h.uptime24 >= 99.5 ? "ok" : h.uptime24 >= 95 ? "warn" : "bad"}" onclick="hostHistory(${h.id}, '${esc(h.fqdn)}')" title="Klik voor de geschiedenis">${h.uptime24}%</a>`}</td>
        <td><code>${esc(h.target)}</code></td>
        <td>${h.pve_vmid ? `<span class="badge">${h.pve_type === "lxc" ? "CT" : "VM"} ${h.pve_vmid}</span> ${esc(h.pve_name || "")}<div class="sub">${esc(h.pve_node || "")}${h.follow_ip ? " · volgt IP" : ""}</div>` : `<span class="sub">handmatig</span>`}</td>
        <td>${certBadge(h.cert)}</td>
        <td>${sec}</td>
        <td><div class="actions">${h.system ? `<button class="btn small" onclick="editHost(${h.id})">Bereikbaarheid</button>` : `
          <button class="btn small" onclick="testHost(${h.id})" title="Verbinding testen: rechtstreeks en via Traefik">Test</button>
          <button class="btn small" onclick="toggleHost(${h.id})">${h.enabled ? "Uit" : "Aan"}</button>
          <button class="btn small" onclick="hostAdvanced(${h.id})" title="Geavanceerd: uploadlimiet en aanvraaglimiet">⚙</button>
          <button class="btn small" onclick="editHost(${h.id})">Bewerk</button>
          <button class="btn small danger" onclick="delHost(${h.id}, '${esc(h.fqdn)}')">✕</button>`}
        </div></td></tr>`;
    }).join("")}</tbody></table>`;
}

async function hostHistory(id, name) {
  try {
    const d = await api(`/api/hosts/${id}/history`);
    const col = (r) => r == null ? "var(--line, #444)" : r >= 0.99 ? "var(--ok)" : r > 0 ? "var(--warn)" : "var(--bad)";
    const bar = d.buckets.map((r, i) => `<span style="flex:1;height:34px;background:${col(r)};border-radius:2px" title="${esc(new Date((d.since + i * d.bucket_seconds) * 1000).toLocaleString("nl-NL", { weekday: "short", hour: "2-digit", minute: "2-digit" }))}: ${r == null ? "geen meting" : Math.round(r * 100) + "% bereikbaar"}"></span>`).join("");
    const fmt = (v) => v == null ? "–" : v + "%";
    openModal(`Bereikbaarheid — ${name}`, `
      <div style="display:flex;gap:3px">${bar}</div>
      <div class="sub" style="display:flex;justify-content:space-between;margin:4px 0 14px"><span>24 uur geleden</span><span>nu</span></div>
      <div class="form-grid" style="margin-bottom:10px">
        <div><div class="sub">Laatste 24 uur</div><b>${fmt(d.uptime_24h)}</b></div>
        <div><div class="sub">Laatste 7 dagen</div><b>${fmt(d.uptime_7d)}</b></div>
        <div><div class="sub">Gemiddelde reactietijd</div><b>${d.avg_ms == null ? "–" : d.avg_ms + " ms"}</b></div>
      </div>
      <h4 style="margin:12px 0 6px">Laatste storingen (7 dagen)</h4>
      ${d.incidents.length ? `<table><tbody>${d.incidents.map((i) => `<tr><td>${esc(new Date(i.start * 1000).toLocaleString("nl-NL"))}</td><td class="sub">${i.end ? "duurde " + Math.max(1, Math.round((i.end - i.start) / 60)) + " min" : '<span style="color:var(--bad)">duurt nog</span>'}</td></tr>`).join("")}</tbody></table>` : '<p class="sub">Geen storingen in de bewaarde periode.</p>'}
      <p class="sub" style="margin-top:12px">Het dashboard controleert elke minuut en bewaart 7 dagen aan metingen.</p>`);
  } catch (e) { toast(e.message, "bad"); }
}
async function hostAdvanced(id) {
  const o = await api("/api/overview");
  const h = o.hosts.find((x) => x.id === id);
  openModal(`Geavanceerd — ${h.fqdn}`, `<form id="advForm" class="form-grid">
      <label>Maximale uploadgrootte (MB)<input name="up" type="number" min="1" max="102400" value="${h.max_upload_mb || ""}" placeholder="leeg = geen limiet"></label>
      <label>Aanvragen per seconde per bezoeker<input name="rl" type="number" min="0" max="10000" value="${h.rate_limit == null ? "" : h.rate_limit}" placeholder="leeg = standaard (100)"></label>
      <p class="sub full" style="margin:0"><b>Uploadlimiet:</b> zonder limiet kunnen bestanden van elke grootte door. Met een limiet weigert Traefik grotere uploads (413) en buffert het uploads eerst, dus zet hem alleen aan als je een bovengrens wilt.<br>
      <b>Aanvragen:</b> standaard mag een bezoeker 100 aanvragen per seconde doen (piek 200). Apps die veel kleine bestanden laden, zoals een bibliotheek met thumbnails, kunnen daar tegenaan lopen: verhoog dit dan, of vul 0 in voor geen limiet.<br>
      <b>WebSockets</b> werken altijd; daar hoef je niets voor in te stellen.</p>
      <div class="form-foot full"><button type="button" class="btn" onclick="closeModal()">Annuleren</button><button class="btn primary">Opslaan</button></div></form>`);
  $("#advForm").addEventListener("submit", async (e) => {
    e.preventDefault(); const f = e.target;
    const num = (v) => (v === "" ? null : +v);
    try { await api(`/api/hosts/${id}/advanced`, { method: "PUT", body: { max_upload_mb: num(f.up.value), rate_limit: num(f.rl.value) } }); closeModal(); toast("Opgeslagen", "ok"); render(); } catch (err) { toast(err.message, "bad"); }
  });
}
async function toggleHost(id) { try { await api(`/api/hosts/${id}/toggle`, { method: "POST" }); render(); } catch (e) { toast(e.message, "bad"); } }
async function delHost(id, name) {
  if (!confirm(`${name} verwijderen?\nDe route verdwijnt en een automatisch beheerd DNS-record wordt opgeruimd.`)) return;
  try { await api(`/api/hosts/${id}`, { method: "DELETE" }); toast(`${name} verwijderd`, "ok"); render(); } catch (e) { toast(e.message, "bad"); }
}
/* ---- Home Assistant: blok voor configuration.yaml ---- */
function proxyIp() { const hn = location.hostname; return /^\d+\.\d+\.\d+\.\d+$/.test(hn) ? hn : "IP-VAN-DE-PROXY"; }
function haYaml() { return `http:\n  use_x_forwarded_for: true\n  trusted_proxies:\n    - ${proxyIp()}`; }
function haBlock() {
  return `<div class="notice info ha-block"><b>Home Assistant</b>: zet dit in <code>configuration.yaml</code> en herstart Home Assistant volledig (alleen de configuratie controleren is niet genoeg). Anders geeft HA via de proxy <i>400: Bad Request</i>.
    <pre class="yaml">${esc(haYaml())}</pre>
    <button type="button" class="btn small" onclick="copyText(haYaml(), this)">Kopiëren</button>
    <span class="sub">${proxyIp() === "IP-VAN-DE-PROXY" ? "Vul het IP-adres van deze proxy-container in." : "Dit is het IP-adres van deze proxy-container."} MFA is voor Home Assistant niet nodig: HA heeft een eigen login met 2FA, en de HA-app werkt niet met het MFA-inlogportaal.</span></div>`;
}
async function copyText(t, btn) {
  try { await navigator.clipboard.writeText(t); } catch (e) {
    const ta = document.createElement("textarea"); ta.value = t; document.body.appendChild(ta); ta.select(); document.execCommand("copy"); ta.remove();
  }
  if (btn) { const o = btn.textContent; btn.textContent = "Gekopieerd ✓"; setTimeout(() => { btn.textContent = o; }, 1500); }
}

/* ---- verbindingstest ---- */
async function testHost(id) {
  const hs = await api("/api/hosts"); const h = hs.find((x) => x.id === id);
  const ha = +h.target_port === 8123;
  openModal(`Verbinding testen — ${h.fqdn}`, `
    <p class="sub" style="margin-top:0">Test vanaf de proxy: eerst rechtstreeks naar <code>${esc(h.target)}</code>, daarna via Traefik zoals een bezoeker. ${ha ? "Voor Home Assistant wordt ook de WebSocket getest." : "Vul een WebSocket-pad in als de app WebSockets gebruikt."}</p>
    <div class="form-grid" style="grid-template-columns:1fr 1fr auto;align-items:end">
      <label>Pad<input id="tPath" value="/" placeholder="/"></label>
      <label>WebSocket-pad (optioneel)<input id="tWs" value="${ha ? "/api/websocket" : ""}" placeholder="bijv. /ws"></label>
      <button class="btn primary" id="tRun">Testen</button>
    </div>
    <div id="tOut" style="margin-top:14px"></div>
    <div class="form-foot"><button type="button" class="btn" data-close>Sluiten</button></div>`);
  const run = async () => {
    $("#tRun").disabled = true; $("#tOut").innerHTML = `<div class="empty">Bezig met testen…</div>`;
    try {
      const r = await api(`/api/hosts/${id}/test`, { method: "POST", body: { path: $("#tPath").value || "/", ws_path: $("#tWs").value || null } });
      const icon = { ok: "✓", warn: "!", bad: "✕", info: "i" };
      $("#tOut").innerHTML = `<div class="tsteps">${r.steps.map((s) => `
          <div class="tstep ${s.level}"><span class="ti">${icon[s.level]}</span>
            <div><b>${esc(s.label)}</b> <code class="sub">${esc(s.url)}</code><div>${esc(s.message)}${s.ms != null ? ` <span class="sub">· ${s.ms} ms</span>` : ""}</div></div></div>`).join("")}</div>
        ${r.advice.map((a) => `<div class="notice ${r.steps.some((s) => s.level === "bad") ? "warn" : "info"}">${esc(a)}</div>`).join("")}
        ${r.home_assistant ? haBlock() : ""}`;
    } catch (e) { $("#tOut").innerHTML = `<div class="notice warn">${esc(e.message)}</div>`; }
    finally { $("#tRun").disabled = false; }
  };
  $("#tRun").onclick = run; run();
}

async function editHost(id) {
  const hs = await api("/api/hosts"); const h = hs.find((x) => x.id === id);
  if (h.system) return portalModal(h);
  hostModal(h);
}

async function portalModal(h) {
  if (!S.settings) S.settings = await api("/api/settings");
  const cfs = S.settings.cloudflare, isCf = h.dns_provider === "cloudflare";
  const opt = (val, label, ok) => `<label class="via-opt ${ok ? "" : "disabled"}"><input type="radio" name="expose" value="${val}" ${h.expose === val ? "checked" : ""} ${ok ? "" : "disabled"}><b>${label}</b></label>`;
  openModal(`MFA-portaal ${h.fqdn}`, `<form id="portalForm">
    <div class="notice info">Dit inlogportaal wordt automatisch aangemaakt en verwijderd. Kies hier alleen hoe het bereikbaar is. Gebruik dezelfde manier als de hosts die je met MFA beschermt.</div>
    <div class="via">${opt("direct", "Direct", true)}${opt("cf_proxy", "Cloudflare-proxy", isCf && cfs.configured)}${opt("cf_tunnel", "Cloudflare Tunnel", isCf && cfs.tunnel)}</div>
    <p class="err" id="portalErr"></p>
    <div class="form-foot"><button type="button" class="btn" data-close>Annuleren</button><button class="btn primary">Opslaan</button></div></form>`);
  $("#portalForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const expose = e.target.querySelector("input[name=expose]:checked").value;
    try {
      await api(`/api/hosts/${h.id}`, { method: "PUT", body: { subdomain: h.subdomain, domain_id: h.domain_id, target_host: h.target_host, target_port: h.target_port, expose } });
      closeModal(); toast("Opgeslagen", "ok"); render();
    } catch (err) { $("#portalErr").textContent = err.message; }
  });
}
async function syncDns() {
  toast("DNS-sync gestart…");
  try { const r = await api("/api/dns/sync", { method: "POST" }); r.result.forEach((m) => toast(m, /fout|mislukt|→ [45]\d\d|Kon /i.test(m) ? "bad" : "ok")); render(); } catch (e) { toast(e.message, "bad"); }
}

/* ---- host modal ---- */
async function hostModal(h = null, pre = {}) {
  if (!S.domains.length) S.domains = await api("/api/domains");
  if (!S.domains.length) { toast("Voeg eerst een domein toe", "bad"); go("domains"); return; }
  const v = { subdomain: "", domain_id: S.domains[0].id, target_scheme: "http", target_host: "", target_port: 80,
    enabled: 1, manage_dns: 1, follow_ip: 1, auth_user: "", ip_allow: "", notes: "", expose: "direct", cf_access: 0, ...pre, ...(h || {}) };
  if (!S.settings) S.settings = await api("/api/settings");
  const cfs = S.settings.cloudflare;
  let mfaInfo = { users: [], settings: {} };
  try { mfaInfo = await api("/api/mfa"); } catch (e) { /* MFA niet beschikbaar */ }
  const mfaUsers = mfaInfo.users.filter((u) => !u.disabled).length;
  const domOpts = S.domains.map((d) => `<option value="${d.id}" ${d.id === v.domain_id ? "selected" : ""}>${esc(d.name)}</option>`).join("");
  const fromPve = !!v.pve_vmid;
  openModal(h ? `Bewerk ${h.fqdn}` : "Host publiceren", `
    <form id="hostForm">
      ${fromPve ? `<div class="notice info">Gekoppeld aan ${v.pve_type === "lxc" ? "container" : "VM"} <b>${esc(v.pve_name)}</b> (${esc(v.pve_vmid)}) op ${esc(v.pve_node)}.</div>` : ""}
      ${h ? "" : `<div class="tpl"><span class="sub">Sjabloon:</span>
        <button type="button" class="chip" id="tplHa" title="Poort 8123 over http, zonder MFA, met uitleg voor configuration.yaml">🏠 Home Assistant</button></div>`}
      <div class="form-grid">
        <label class="full">Publieke hostnaam
          <div class="hostline"><input name="subdomain" placeholder="bijv. modelarr  (of @ voor het domein zelf)" value="${esc(v.subdomain)}" required>
          <span>.</span><select name="domain_id">${domOpts}</select></div>
        </label>
        <label>Protocol naar doel<select name="target_scheme">
          <option value="http" ${v.target_scheme === "http" ? "selected" : ""}>http</option>
          <option value="https" ${v.target_scheme === "https" ? "selected" : ""}>https (self-signed toegestaan)</option></select></label>
        <div class="form-grid" style="grid-template-columns:2fr 1fr;gap:10px">
          <label>Doel-IP / host<input name="target_host" value="${esc(v.target_host)}" placeholder="192.168.2.50" required></label>
          <label>Poort<input name="target_port" type="number" min="1" max="65535" value="${esc(v.target_port)}" required></label>
        </div>
        <div class="full scanbox">
          <div class="scanhead"><button type="button" class="btn small" id="scanBtn">🔍 Poorten zoeken</button>
            <span class="sub" id="scanMsg">Zoekt welke webpoorten op het doel-IP open staan (http/https).</span></div>
          <div class="chips" id="scanChips"></div>
        </div>
        <fieldset class="full"><legend>Bereikbaar via</legend>
          <div class="via" id="via">
            <label class="via-opt"><input type="radio" name="expose" value="direct" ${v.expose === "direct" ? "checked" : ""}>
              <b>Direct</b><span>Via poort 443 op je router. Werkt met TransIP en Cloudflare (grijs wolkje).</span></label>
            <label class="via-opt"><input type="radio" name="expose" value="cf_proxy" ${v.expose === "cf_proxy" ? "checked" : ""}>
              <b>Cloudflare-proxy</b><span>Oranje wolkje: IP verborgen, DDoS + WAF. Poort 443 blijft open, alleen voor Cloudflare.</span></label>
            <label class="via-opt"><input type="radio" name="expose" value="cf_tunnel" ${v.expose === "cf_tunnel" ? "checked" : ""}>
              <b>Cloudflare Tunnel</b><span>Geen open poort nodig. Verkeer komt binnen via cloudflared.</span></label>
          </div>
          <p class="sub" id="viaHint" style="margin:0"></p>
          <label class="check" id="accessRow"><input type="checkbox" name="cf_access" ${v.cf_access ? "checked" : ""}> Cloudflare Access: eerst inloggen bij Cloudflare (e-mailcode) — instellen onder <a onclick="closeModal();go('cloudflare')">Cloudflare</a></label>
        </fieldset>
        <div class="full preview" id="pv"></div>
        <div class="full" id="haHint"></div>
        <fieldset class="full"><legend>Opties</legend>
          <label class="check"><input type="checkbox" name="enabled" ${v.enabled ? "checked" : ""}> Actief</label>
          <label class="check"><input type="checkbox" name="manage_dns" ${v.manage_dns ? "checked" : ""}> DNS-record automatisch bijhouden (TransIP of Cloudflare)</label>
          <label class="check"><input type="checkbox" name="shield" ${v.shield === 0 || v.shield === false ? "" : "checked"}> Beveiliging toepassen (CrowdSec, blacklists, landblokkering — zie pagina Beveiliging)</label>
          ${fromPve ? `<label class="check"><input type="checkbox" name="follow_ip" ${v.follow_ip ? "checked" : ""}> Doel-IP automatisch volgen als de container een nieuw IP krijgt</label>` : ""}
        </fieldset>
        <fieldset class="full"><legend>Toegang beperken (optioneel)</legend>
          <div class="form-grid">
            <label>Login-gebruiker<input name="auth_user" value="${esc(v.auth_user || "")}" autocomplete="off"></label>
            <label>Wachtwoord ${h && h.has_auth ? "(leeg = ongewijzigd)" : ""}<input name="auth_password" type="password" autocomplete="new-password"></label>
            <label class="full">Alleen deze IP's / netwerken (komma-gescheiden)<input name="ip_allow" value="${esc(v.ip_allow || "")}" placeholder="bijv. 84.12.34.56/32, 192.168.0.0/16"></label>
          </div>
        </fieldset>
        <fieldset class="full"><legend>Inloggen met MFA</legend>
          <label class="check"><input type="checkbox" name="mfa" ${v.mfa ? "checked" : ""} ${mfaUsers || v.mfa ? "" : "disabled"}> Eerst inloggen met wachtwoord + authenticator-app of passkey (Authelia)</label>
          <p class="sub" style="margin:0">${mfaUsers ? `Vanaf het vertrouwde LAN (${esc(mfaInfo.settings.trusted_lan || "")}) is geen login nodig.` : `Maak eerst een gebruiker aan op de pagina <a onclick="closeModal();go('mfa')">MFA-login</a>.`}</p>
          <label id="bypassRow">Paden zonder MFA (optioneel, komma-gescheiden) — voor apps met een eigen token
            <input name="mfa_bypass" value="${esc(v.mfa_bypass || "")}" placeholder="bijv. /api, /share"></label>
          <div class="notice warn" id="mfaWarn" style="margin:0;display:none"></div>
        </fieldset>
        <label class="full">Notitie<input name="notes" value="${esc(v.notes || "")}"></label>
      </div>
      <p class="err" id="hostErr"></p>
      <div class="form-foot"><button type="button" class="btn" data-close>Annuleren</button><button class="btn primary" type="submit">${h ? "Opslaan" : "Publiceren"}</button></div>
    </form>`);
  const f = $("#hostForm");
  const pv = () => {
    const d = S.domains.find((x) => x.id == f.domain_id.value);
    const isCf = d.dns_provider === "cloudflare";
    $$("input[name=expose]", f).forEach((r) => {
      const dis = r.value !== "direct" && (!isCf || !cfs.configured || (r.value === "cf_tunnel" && !cfs.tunnel));
      r.disabled = dis; r.closest(".via-opt").classList.toggle("disabled", dis);
      if (dis && r.checked) f.querySelector("input[name=expose][value=direct]").checked = true;
    });
    const mode = f.querySelector("input[name=expose]:checked").value;
    $("#viaHint").innerHTML = !isCf ? `${esc(d.name)} gebruikt TransIP-DNS: alleen Direct is mogelijk. Zet de DNS van dit domein op Cloudflare om de andere opties te gebruiken.`
      : !cfs.configured ? "CF_API_TOKEN ontbreekt in .env." : !cfs.tunnel ? "Tunnel uitgeschakeld: zet CF_TUNNEL_TOKEN en COMPOSE_PROFILES=cloudflare in .env." : "";
    $("#accessRow").style.display = mode === "direct" ? "none" : "";
    const mfaOn = f.mfa.checked;
    $("#bypassRow").style.display = mfaOn ? "" : "none";
    const warns = [];
    if (mfaOn && mode !== "direct" && f.cf_access.checked) warns.push("Cloudflare Access staat ook aan: je logt dan twee keer in. Kies er één.");
    if (mfaOn && f.auth_user.value) warns.push("Er is ook een basic-auth-login ingesteld. Met MFA is die overbodig; maak de login-gebruiker leeg.");
    $("#mfaWarn").style.display = warns.length ? "" : "none"; $("#mfaWarn").innerHTML = warns.map(esc).join("<br>");
    const sub = f.subdomain.value.trim().toLowerCase();
    const fq = !sub || sub === "@" ? d.name : `${sub}.${d.name}`;
    f.querySelector("#pv").innerHTML = `<b>https://${esc(fq)}</b> → <code>${esc(f.target_scheme.value)}://${esc(f.target_host.value || "?")}:${esc(f.target_port.value)}</code>
      <div class="sub">${d.wildcard ? `Gebruikt wildcard-certificaat *.${esc(d.name)}` : "Krijgt een eigen certificaat"} via ${isCf ? "Cloudflare" : "TransIP"} · ${
        mode === "cf_tunnel" ? "DNS: CNAME naar de tunnel" : mode === "cf_proxy" ? "DNS: A-record, proxied" : "DNS: A-record naar je publieke IP"}</div>`;
    const isHa = +f.target_port.value === 8123;
    if (isHa !== !!$("#haHint").dataset.on) { $("#haHint").innerHTML = isHa ? haBlock() : ""; $("#haHint").dataset.on = isHa ? "1" : ""; }
    if (isHa && mfaOn) warns.push("MFA staat aan: de Home Assistant-app op je telefoon werkt dan niet. HA heeft een eigen login met 2FA.");
    $("#mfaWarn").style.display = warns.length ? "" : "none"; $("#mfaWarn").innerHTML = warns.map(esc).join("<br>");
  };
  ["input", "change"].forEach((ev) => f.addEventListener(ev, pv)); pv();

  let portTouched = !!h;
  f.target_port.addEventListener("input", () => { portTouched = true; });
  const pick = (port, scheme) => {
    f.target_port.value = port; if (scheme) f.target_scheme.value = scheme;
    $$("#scanChips .chip").forEach((c) => c.classList.toggle("on", +c.dataset.port === +port));
    pv();
  };
  const runScan = async () => {
    const ip = f.target_host.value.trim();
    if (!ip) { $("#scanMsg").textContent = "Vul eerst een doel-IP in."; return; }
    $("#scanBtn").disabled = true; $("#scanChips").innerHTML = "";
    $("#scanMsg").textContent = `Scannen van ${ip}…`;
    try {
      const r = await api(`/api/scan?host=${encodeURIComponent(ip)}&tags=${encodeURIComponent((v._tags || []).join(";"))}`);
      const web = r.found.filter((x) => x.web), other = r.found.filter((x) => !x.web);
      $("#scanMsg").innerHTML = web.length
        ? `${web.length} webpoort(en) gevonden${r.suggest ? ` — <b>${r.suggest.port}</b> ${r.suggest.source === "tag" ? "(uit Proxmox-tag)" : "voorgesteld"}` : ""}. Klik om te kiezen.`
        : `Geen webpoort gevonden in ${r.scanned} bekende poorten${other.length ? ` (wel open: ${other.map((x) => x.port).join(", ")})` : ""}. Vul de poort handmatig in, of geef de container in Proxmox de tag <code>port-1234</code>.`;
      $("#scanChips").innerHTML = web.map((x) => `<button type="button" class="chip ${x.sensitive ? "warn" : ""}" data-port="${x.port}" data-scheme="${x.scheme}" title="${esc(x.server || "")}${x.sensitive ? " — " + esc(x.sensitive) : ""}">
          <b>${x.port}</b> <span>${x.scheme}</span>${x.title ? ` · ${esc(x.title)}` : ""}${x.sensitive ? " ⚠" : ""}</button>`).join("");
      $$("#scanChips .chip").forEach((c) => c.addEventListener("click", () => { portTouched = true; pick(c.dataset.port, c.dataset.scheme); }));
      if (r.suggest && !portTouched) pick(r.suggest.port, r.suggest.scheme);
      else if (!portTouched) pv();
    } catch (e) { $("#scanMsg").textContent = e.message; }
    finally { $("#scanBtn").disabled = false; }
  };
  $("#scanBtn").onclick = runScan;
  if ($("#tplHa")) $("#tplHa").onclick = () => {
    portTouched = true; pick(8123, "http");
    f.mfa.checked = false; f.auth_user.value = ""; f.ip_allow.value = "";
    if (!f.subdomain.value.trim()) f.subdomain.value = "ha";
    $("#tplHa").classList.add("on"); pv();
  };
  if (v._autoscan) runScan();
  f.addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = {
      subdomain: f.subdomain.value, domain_id: +f.domain_id.value, target_scheme: f.target_scheme.value,
      target_host: f.target_host.value, target_port: +f.target_port.value,
      enabled: f.enabled.checked, manage_dns: f.manage_dns.checked, follow_ip: f.follow_ip ? f.follow_ip.checked : false,
      auth_user: f.auth_user.value || null, auth_password: f.auth_password.value || null,
      remove_auth: !f.auth_user.value, ip_allow: f.ip_allow.value || null, notes: f.notes.value || null,
      pve_cluster: v.pve_cluster ?? null, pve_node: v.pve_node ?? null, pve_type: v.pve_type ?? null,
      pve_vmid: v.pve_vmid ?? null, pve_name: v.pve_name ?? null, force: false,
      expose: f.querySelector("input[name=expose]:checked").value, cf_access: f.cf_access.checked,
      mfa: f.mfa.checked, mfa_bypass: f.mfa_bypass.value || null, shield: f.shield.checked,
    };
    if (body.auth_user && !body.auth_password && !(h && h.has_auth)) { $("#hostErr").textContent = "Vul een wachtwoord in voor de login"; return; }
    const send = async () => h ? api(`/api/hosts/${h.id}`, { method: "PUT", body }) : api("/api/hosts", { method: "POST", body });
    try { await send(); }
    catch (err) {
      if (err.status === 428 && confirm(`⚠ ${err.message}\n\nToch publiceren?`)) { body.force = true; try { await send(); } catch (e2) { $("#hostErr").textContent = e2.message; return; } }
      else { $("#hostErr").textContent = err.status === 428 ? "Geannuleerd" : err.message; return; }
    }
    closeModal(); toast(h ? "Opgeslagen" : "Gepubliceerd — certificaat en DNS worden geregeld", "ok");
    if (S.view !== "hosts") go("hosts"); else render();
  });
}

/* ---- proxmox ---- */
VIEWS.proxmox = async () => {
  S.pve = await api("/api/pve");
  actions(`<button class="btn" id="refresh">↻ Vernieuwen</button><button class="btn primary" id="addPve">+ Proxmox koppelen</button>`);
  $("#addPve").onclick = pveModal;
  $("#refresh").onclick = async () => { $("#guestCard").innerHTML = `<div class="empty">Ophalen…</div>`; drawGuests(await api("/api/pve/guests?refresh=true")); };
  $("#view").innerHTML = `
    <div class="card"><div class="card-head"><h3>Koppelingen</h3><span class="sub">Cluster of losse node — per stuk een API-token</span></div>
      ${S.pve.length ? `<div class="tablewrap"><table><thead><tr><th>Naam</th><th>URL</th><th>Token</th><th>TLS</th><th></th></tr></thead><tbody>
        ${S.pve.map((p) => `<tr><td>${esc(p.name)}</td><td><code>${esc(p.url)}</code></td><td><code>${esc(p.token_id)}</code></td>
        <td>${p.verify_ssl ? "gecontroleerd" : '<span class="sub">self-signed ok</span>'}</td>
        <td><div class="actions"><button class="btn small danger" onclick="delPve(${p.id}, '${esc(p.name)}')">✕</button></div></td></tr>`).join("")}
        </tbody></table></div>` : `<div class="empty">Nog geen Proxmox gekoppeld.</div>`}
    </div>
    <div class="card" id="guestCard"><div class="empty">Ophalen…</div></div>`;
  if (S.pve.length) drawGuests(await api("/api/pve/guests")); else $("#guestCard").innerHTML = "";
};

function drawGuests(r) {
  const errs = Object.entries(r.errors || {}).map(([k, v]) => `<div class="notice bad"><b>${esc(k)}</b>: ${esc(v)}</div>`).join("");
  window._guests = r.guests;
  $("#guestCard").innerHTML = `<div class="card-head"><h3>Containers &amp; VM's</h3><span class="sub">bijgewerkt ${ago(r.checked)}</span></div>
    ${errs ? `<div class="card-body">${errs}</div>` : ""}
    <div class="tablewrap"><table><thead><tr><th></th><th>ID</th><th>Naam</th><th>Type</th><th>Node</th><th>IP</th><th>Extern</th><th></th></tr></thead><tbody>
    ${r.guests.map((g, i) => `<tr>
      <td><span class="dot ${g.status === "running" ? "ok" : ""}" title="${esc(g.status)}"></span></td>
      <td>${esc(g.vmid)}</td>
      <td>${esc(g.name)}${g.tags.length ? `<div class="sub">${g.tags.map(esc).join(", ")}</div>` : ""}</td>
      <td><span class="badge">${g.type === "lxc" ? "CT" : "VM"}</span></td>
      <td>${esc(g.node)}<div class="sub">${esc(g.cluster)}</div></td>
      <td>${g.ips.length ? g.ips.map((x) => `<code>${esc(x)}</code>`).join("<br>") : `<span class="sub">${g.status === "running" ? (g.type === "qemu" ? "geen guest-agent?" : "onbekend") : "uit"}</span>`}</td>
      <td>${g.published.length ? g.published.map((p) => `<span class="badge ok">${esc(p)}</span>`).join(" ") : '<span class="sub">–</span>'}</td>
      <td><div class="actions"><button class="btn small primary" onclick="publishGuest(${i})" ${g.ips.length ? "" : "disabled"}>Extern beschikbaar maken</button></div></td>
    </tr>`).join("") || `<tr><td colspan="8" class="empty">Geen containers gevonden</td></tr>`}
    </tbody></table></div>`;
}

function publishGuest(i) {
  const g = window._guests[i];
  const slug = g.name.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-|-$/g, "");
  hostModal(null, { subdomain: slug, target_host: g.ips[0], target_port: 80, pve_cluster: g.cluster_id,
    pve_node: g.node, pve_type: g.type, pve_vmid: g.vmid, pve_name: g.name, follow_ip: 1, _tags: g.tags, _autoscan: true });
}

function pveModal() {
  openModal("Proxmox koppelen", `
    <div class="notice info">Maak in Proxmox een API-token aan: <i>Datacenter → Permissions → API Tokens</i>. Geef het token de rol <b>PVEAuditor</b> op <code>/</code>. Voor IP's van VM's (via guest-agent) heeft het ook <b>VM.Monitor</b> (PVE 8) of <b>VM.GuestAgent.Audit</b> (PVE 9) nodig.</div>
    <form id="pveForm"><div class="form-grid">
      <label>Naam<input name="name" placeholder="Cluster thuis" required></label>
      <label>URL<input name="url" placeholder="https://192.168.2.90:8006" required></label>
      <label>Token-ID<input name="token_id" placeholder="proxy@pve!dashboard" required></label>
      <label>Secret<input name="token_secret" type="password" required></label>
      <label class="check full"><input type="checkbox" name="verify_ssl"> TLS-certificaat controleren (uit laten bij standaard self-signed)</label>
    </div>
    <p class="err" id="pveErr"></p>
    <div class="form-foot"><button type="button" class="btn" id="pveTest">Test verbinding</button><button class="btn primary" type="submit">Opslaan</button></div></form>`);
  const f = $("#pveForm");
  const body = () => ({ name: f.name.value, url: f.url.value, token_id: f.token_id.value, token_secret: f.token_secret.value, verify_ssl: f.verify_ssl.checked });
  $("#pveTest").onclick = async () => {
    $("#pveErr").textContent = "Testen…";
    try { const r = await api("/api/pve/test", { method: "POST", body: body() }); $("#pveErr").innerHTML = `<span style="color:var(--ok)">✓ Proxmox ${esc(r.version)} — nodes: ${esc(r.nodes.join(", ") || "losse node")}</span>`; }
    catch (e) { $("#pveErr").textContent = e.message; }
  };
  f.addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await api("/api/pve", { method: "POST", body: body() }); closeModal(); toast("Proxmox gekoppeld", "ok"); render(); }
    catch (err) { $("#pveErr").textContent = err.message; }
  });
}
async function delPve(id, name) { if (!confirm(`Koppeling "${name}" verwijderen?`)) return; await api(`/api/pve/${id}`, { method: "DELETE" }); render(); }

/* ---- certificaten ---- */
VIEWS.certs = async () => {
  const r = await api("/api/certs");
  actions(`<button class="btn" onclick="render()">↻ Vernieuwen</button>`);
  $("#view").innerHTML = `
    <div class="notice info">Traefik vraagt certificaten automatisch aan via de TransIP DNS-challenge en vernieuwt ze vanzelf zo'n 30 dagen voor ze verlopen.${r.account ? ` ACME-account: <b>${esc(r.account)}</b>.` : ""}</div>
    ${!r.available ? `<div class="notice warn">Nog geen <code>acme.json</code> gevonden${r.error ? ` (${esc(r.error)})` : ""}. Na het toevoegen van een domein duurt de eerste aanvraag een paar minuten (DNS-propagatie).</div>` : ""}
    <div class="card"><div class="tablewrap"><table><thead><tr><th>Certificaat</th><th>Namen</th><th>Uitgever</th><th>Geldig vanaf</th><th>Verloopt</th><th>Status</th></tr></thead><tbody>
    ${r.certs.map((c) => `<tr><td class="fqdn">${esc(c.main)}</td><td>${[c.main, ...c.sans].map((n) => `<code>${esc(n)}</code>`).join("<br>")}</td>
      <td class="sub">${esc((c.issuer || "").replace(/^.*?CN=([^,]+).*$/, "$1"))}</td>
      <td>${fmtDate(c.not_before)}</td><td>${fmtDate(c.not_after)}</td><td>${certBadge(c)}</td></tr>`).join("") || `<tr><td colspan="6" class="empty">Nog geen certificaten</td></tr>`}
    </tbody></table></div></div>`;
};

/* ---- domeinen & DNS ---- */
VIEWS.domains = async () => {
  S.domains = await api("/api/domains");
  actions(`<button class="btn" id="syncDns2">↻ DNS-sync</button><button class="btn primary" id="addDom">+ Domein toevoegen</button>`);
  $("#addDom").onclick = domainModal; $("#syncDns2").onclick = syncDns;
  $("#view").innerHTML = `
    <div class="card"><div class="tablewrap"><table><thead><tr><th>Domein</th><th>DNS bij</th><th>Certificaat</th><th>DNS-beheer</th><th>Hosts</th><th></th></tr></thead><tbody>
    ${S.domains.map((d) => `<tr><td class="fqdn">${esc(d.name)}<div class="sub">${d.wildcard ? `wildcard *.${esc(d.name)}` : "cert per host"}</div></td>
      <td>${d.dns_provider === "cloudflare" ? '<span class="badge warn">Cloudflare</span>' : '<span class="badge info">TransIP</span>'}</td>
      <td>${certBadge(d.cert)}</td>
      <td>${d.manage_dns ? '<span class="badge ok">automatisch</span>' : '<span class="badge">handmatig</span>'}</td>
      <td>${d.hosts}</td>
      <td><div class="actions">
        <button class="btn small" onclick="showDns(${d.id})">DNS-records</button>
        <button class="btn small" onclick="domainEdit(${d.id})">Opties</button>
        <button class="btn small danger" onclick="delDomain(${d.id}, '${esc(d.name)}')">✕</button></div></td></tr>`).join("") || `<tr><td colspan="6" class="empty">Nog geen domeinen</td></tr>`}
    </tbody></table></div></div>
    <div id="dnsCard"></div>`;
};

async function domainModal() {
  if (!S.settings) S.settings = await api("/api/settings");
  const cfOk = S.settings.cloudflare.configured;
  openModal("Domein toevoegen", `<form id="domForm">
    <div class="form-grid">
      <label class="full">DNS van dit domein staat bij
        <select name="provider"><option value="transip">TransIP</option><option value="cloudflare" ${cfOk ? "" : "disabled"}>Cloudflare${cfOk ? "" : " (CF_API_TOKEN ontbreekt)"}</option></select></label>
      <div class="full" id="pickBox"><div class="sub">Domeinen ophalen…</div></div>
      <label class="full">Domeinnaam<input name="name" placeholder="voorbeeld.nl" required></label>
      <label class="check full"><input type="checkbox" name="wildcard" checked> Wildcard-certificaat (*.domein + domein) — aanbevolen</label>
      <label class="check full"><input type="checkbox" name="manage_dns" checked> DNS-records automatisch bijhouden</label>
    </div>
    <p class="err" id="domErr"></p>
    <div class="form-foot"><button type="button" class="btn" data-close>Annuleren</button><button class="btn primary">Toevoegen</button></div></form>`);
  const f = $("#domForm");
  const have = new Set(S.domains.map((d) => d.name));
  const load = async () => {
    const prov = f.provider.value;
    $("#pickBox").innerHTML = `<div class="sub">Domeinen ophalen bij ${prov === "cloudflare" ? "Cloudflare" : "TransIP"}…</div>`;
    try {
      let names, extra = "";
      if (prov === "cloudflare") {
        const zones = (await api("/api/cloudflare/zones")).zones;
        names = zones.map((z) => z.name);
        const pend = zones.filter((z) => z.status !== "active");
        if (pend.length) extra = `<div class="notice warn" style="margin-top:8px">Nog niet actief bij Cloudflare: ${pend.map((z) => `<b>${esc(z.name)}</b> (zet bij TransIP de nameservers op ${esc(z.name_servers.join(" en "))})`).join(", ")}</div>`;
      } else names = (await api("/api/transip/domains")).domains;
      const avail = names.filter((n) => !have.has(n));
      $("#pickBox").innerHTML = (avail.length ? `<label>Kies uit je account<select name="pick"><option value="">—</option>${avail.map((n) => `<option>${esc(n)}</option>`).join("")}</select></label>` : `<div class="sub">Geen nieuwe domeinen gevonden in je account.</div>`) + extra;
      if (f.pick) f.pick.onchange = () => { f.name.value = f.pick.value; };
    } catch (e) { $("#pickBox").innerHTML = `<div class="notice warn">Ophalen mislukt: ${esc(e.message)} — vul de naam handmatig in.</div>`; }
  };
  f.provider.onchange = load; load();
  f.addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await api("/api/domains", { method: "POST", body: { name: f.name.value, wildcard: f.wildcard.checked, manage_dns: f.manage_dns.checked, dns_provider: f.provider.value } });
      closeModal(); toast("Domein toegevoegd — Traefik vraagt nu het certificaat aan", "ok"); render(); }
    catch (err2) { $("#domErr").textContent = err2.message; }
  });
}

function domainEdit(id) {
  const d = S.domains.find((x) => x.id === id);
  openModal(`Opties ${d.name}`, `<form id="deForm"><div class="form-grid">
      <label class="full">DNS van dit domein staat bij<select name="provider">
        <option value="transip" ${d.dns_provider === "transip" ? "selected" : ""}>TransIP</option>
        <option value="cloudflare" ${d.dns_provider === "cloudflare" ? "selected" : ""}>Cloudflare</option></select></label>
      <div class="full notice info" style="margin:0">Overstappen naar Cloudflare? Voeg het domein eerst toe in Cloudflare en zet bij TransIP de nameservers op die van Cloudflare. Het certificaat wordt daarna via Cloudflare aangevraagd.</div>
      <label class="check full"><input type="checkbox" name="wildcard" ${d.wildcard ? "checked" : ""}> Wildcard-certificaat</label>
      <label class="check full"><input type="checkbox" name="manage_dns" ${d.manage_dns ? "checked" : ""}> DNS-records automatisch bijhouden</label></div>
      <p class="err" id="deErr"></p>
      <div class="form-foot"><button type="button" class="btn" data-close>Annuleren</button><button class="btn primary">Opslaan</button></div></form>`);
  $("#deForm").addEventListener("submit", async (e) => {
    e.preventDefault(); const f = e.target;
    try { await api(`/api/domains/${id}`, { method: "PUT", body: { name: d.name, wildcard: f.wildcard.checked, manage_dns: f.manage_dns.checked, dns_provider: f.provider.value } });
      closeModal(); render(); }
    catch (err) { $("#deErr").textContent = err.message; }
  });
}
async function delDomain(id, name) {
  if (!confirm(`Domein ${name} verwijderen uit het dashboard?\n(Bij TransIP verandert er niets.)`)) return;
  try { await api(`/api/domains/${id}`, { method: "DELETE" }); render(); } catch (e) { toast(e.message, "bad"); }
}
async function showDns(id) {
  $("#dnsCard").innerHTML = `<div class="card"><div class="empty">Records ophalen…</div></div>`;
  try {
    const r = await api(`/api/domains/${id}/dns`);
    $("#dnsCard").innerHTML = `<div class="card"><div class="card-head"><h3>DNS-records ${esc(r.domain)}</h3><span class="sub">Rechtstreeks uit ${r.provider === "cloudflare" ? "Cloudflare" : "TransIP"} · <span class="badge ok">beheerd</span> = door dit dashboard</span></div>
      <div class="tablewrap"><table><thead><tr><th>Naam</th><th>Type</th><th>Inhoud</th><th>TTL</th><th></th></tr></thead><tbody>
      ${r.entries.map((e) => `<tr><td>${esc(e.name)}</td><td><span class="badge">${esc(e.type)}</span></td><td><code style="word-break:break-all">${esc(e.content)}</code></td><td>${esc(e.expire)}${e.proxied ? ' <span class="badge warn">proxied</span>' : ""}</td><td>${e.managed ? '<span class="badge ok">beheerd</span>' : ""}</td></tr>`).join("")}
      </tbody></table></div></div>`;
  } catch (e) { $("#dnsCard").innerHTML = `<div class="notice bad">${esc(e.message)}</div>`; }
}

/* ---- systeem ---- */
VIEWS.cloudflare = async () => {
  const c = await api("/api/cloudflare/status");
  actions(`<button class="btn" onclick="render()">↻ Vernieuwen</button><button class="btn" id="cfSync">↻ Synchroniseren</button>`);
  $("#cfSync").onclick = syncDns;
  const t = c.tunnel;
  const tState = !c.tunnel_configured ? '<span class="badge">niet ingesteld</span>'
    : !t ? '<span class="badge bad">onbekend</span>'
    : `<span class="badge ${t.status === "healthy" ? "ok" : t.status === "degraded" ? "warn" : "bad"}">${esc(t.status)}</span>`;
  $("#view").innerHTML = `
    ${!c.configured ? `<div class="notice warn">Cloudflare is nog niet gekoppeld. Zet <code>CF_API_TOKEN</code> (en voor de tunnel <code>CF_TUNNEL_TOKEN</code> + <code>COMPOSE_PROFILES=cloudflare</code>) in .env en draai <code>docker compose up -d</code>. Zie de README voor de benodigde rechten.</div>` : ""}
    ${c.errors.map((e) => `<div class="notice bad">${esc(e)}</div>`).join("")}
    <div class="card"><div class="card-head"><h3>Tunnel</h3>${tState}</div><div class="card-body kv">
      <div>Naam</div><div>${esc(t?.name || "–")}</div>
      <div>Tunnel-ID</div><div><code>${esc(t?.id || "–")}</code></div>
      <div>Verbindingen</div><div>${t && t.connections.length ? t.connections.map((x) => `<span class="badge info">${esc(x.colo)}</span>`).join(" ") : "–"}</div>
      <div>Doel in de stack</div><div><code>${esc(c.origin)}</code> <span class="sub">(cloudflared → Traefik)</span></div>
    </div>
    ${c.ingress.length ? `<div class="tablewrap"><table><thead><tr><th>Hostnaam</th><th>Service</th></tr></thead><tbody>
      ${c.ingress.map((i) => `<tr><td>${esc(i.hostname || "(alle overige)")}</td><td><code>${esc(i.service)}</code></td></tr>`).join("")}</tbody></table></div>` : ""}
    </div>
    <div class="card"><div class="card-head"><h3>Cloudflare Access</h3><span class="sub">Geldt voor hosts met het vinkje "Cloudflare Access"</span></div>
      <div class="card-body"><form id="accForm" style="display:grid;gap:10px">
        <label><span>Wie mag erin? E-mailadressen, of <code>@domein.nl</code> voor iedereen met dat domein (komma-gescheiden)</span>
          <textarea name="emails" rows="3" placeholder="jij@voorbeeld.nl, @familie.nl">${esc(c.access_emails.split(",").join(", "))}</textarea></label>
        <div class="sub">Inloggen gaat met een eenmalige code per e-mail. In Cloudflare Zero Trust moet je eenmalig een (gratis) team aanmaken.</div>
        <div><button class="btn primary">Opslaan &amp; toepassen</button></div>
      </form></div></div>
    <div class="card"><div class="card-head"><h3>Beveiliging per modus</h3></div><div class="card-body" style="display:grid;gap:8px">
      <div><span class="badge info">CF-tunnel</span> Traefik accepteert deze hosts alleen van cloudflared en je eigen LAN, dus niemand kan via je publieke IP om Access heen.</div>
      <div><span class="badge warn">CF-proxy</span> Traefik accepteert deze hosts alleen van Cloudflare-servers en je LAN. SSL-modus van de zone wordt op <b>Full (strict)</b> gezet.</div>
      <div class="sub">Cloudflare-IP-ranges (${c.cf_ips.length}) worden dagelijks bijgewerkt. Docker-netwerk: <code>${esc(c.docker_subnet)}</code>.</div>
    </div></div>`;
  $("#accForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { const r = await api("/api/cloudflare/access-emails", { method: "PUT", body: { emails: e.target.emails.value } });
      toast("Opgeslagen", "ok"); r.result.forEach((m) => toast(m)); }
    catch (err) { toast(err.message, "bad"); }
  });
};

S.mfaTab = "settings";
S.act = { hours: 72, user: "", problems: false };
const fmtTime = (iso) => iso ? new Date(iso).toLocaleString("nl-NL", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "–";

VIEWS.mfa = async () => {
  const m = await api("/api/mfa");
  const tabs = `<div class="tabs">
      <a class="${S.mfaTab === "settings" ? "on" : ""}" onclick="S.mfaTab='settings';render()">Instellingen</a>
      <a class="${S.mfaTab === "sso" ? "on" : ""}" onclick="S.mfaTab='sso';render()">SSO-apps</a>
      <a class="${S.mfaTab === "activity" ? "on" : ""}" onclick="S.mfaTab='activity';render()">Inlogactiviteit${m.problems_24h ? ` <span class="badge bad">${m.problems_24h}</span>` : ""}${m.active_bans ? ` <span class="badge warn">${m.active_bans} geblokkeerd</span>` : ""}</a></div>`;
  if (S.mfaTab === "activity") return mfaActivity(tabs);
  if (S.mfaTab === "sso") return mfaSso(tabs);
  return mfaSettings(m, tabs);
};

async function mfaActivity(tabs) {
  const r = await api(`/api/mfa/activity?hours=${S.act.hours}&user=${encodeURIComponent(S.act.user)}&problems=${S.act.problems}`);
  actions(`<button class="btn" onclick="render()">↻ Vernieuwen</button>`);
  const icon = { login: "🔑", "2fa": "📱", code: "✉️", mail: "📮", limit: "⏳", system: "⚙️" };
  const active = r.bans.filter((b) => b.active), old = r.bans.filter((b) => !b.active).slice(0, 5);
  $("#view").innerHTML = `${tabs}
    ${r.mail_problem ? `<div class="notice bad"><b>Mail met codes komt niet aan.</b> Laatste fout (${fmtTime(r.mail_problem.time)}): <code>${esc(r.mail_problem.error || "onbekend")}</code><br>Controleer de SMTP-instellingen op het tabblad Instellingen en verstuur een testmail.</div>` : ""}
    ${!r.log_present ? `<div class="notice info">Nog geen log van Authelia. Redenen van fouten verschijnen zodra Authelia met deze versie opnieuw is gestart.</div>` : ""}
    ${active.length || old.length ? `<div class="card"><div class="card-head"><h3>Blokkades</h3><span class="sub">Na te veel mislukte pogingen (instelbaar bij Sessie &amp; beveiliging)</span></div>
      <div class="tablewrap"><table><thead><tr><th>Wie</th><th>Reden</th><th>Sinds</th><th>Tot</th><th></th></tr></thead><tbody>
      ${[...active, ...old].map((b) => `<tr class="${b.active ? "" : "off"}"><td>${b.kind === "user" ? "👤" : "🌐"} <b>${esc(b.value)}</b></td><td>${esc(b.reason || "")}</td>
        <td>${fmtTime(b.since)}</td><td>${b.permanent ? "permanent" : fmtTime(b.until)}</td>
        <td><div class="actions">${b.active ? `<button class="btn small primary" onclick="unban('${b.kind}','${esc(b.value)}')">Deblokkeren</button>` : `<span class="sub">${b.revoked ? "opgeheven" : "verlopen"}</span>`}</div></td></tr>`).join("")}
      </tbody></table></div></div>` : ""}
    <div class="card"><div class="card-head"><h3>Tijdlijn</h3>
        <div class="hostline" style="gap:8px;flex-wrap:wrap">
          <select id="fUser"><option value="">Alle gebruikers</option>${r.users.map((u) => `<option ${u === S.act.user ? "selected" : ""}>${esc(u)}</option>`).join("")}</select>
          <select id="fHours">${[[24, "24 uur"], [72, "3 dagen"], [168, "7 dagen"], [720, "30 dagen"]].map(([h, l]) => `<option value="${h}" ${h === S.act.hours ? "selected" : ""}>${l}</option>`).join("")}</select>
          <label class="check"><input type="checkbox" id="fProb" ${S.act.problems ? "checked" : ""}> Alleen problemen</label>
        </div></div>
      <div class="tablewrap"><table class="acttable"><thead><tr><th>Tijd</th><th>Gebruiker</th><th>IP</th><th>Gebeurtenis</th></tr></thead><tbody>
      ${r.events.map((e) => `<tr><td class="sub" style="white-space:nowrap">${fmtTime(e.time)}</td><td>${esc(e.user || "–")}</td><td><code>${esc(e.ip || "")}</code></td>
        <td><span class="badge ${e.ok === true ? "ok" : e.ok === false ? "bad" : ""}">${icon[e.kind] || "•"}</span> ${esc(e.title)}
          ${e.detail ? `<div class="sub" style="margin:3px 0 0 32px;word-break:break-word">${esc(e.detail)}</div>` : ""}</td></tr>`).join("") || `<tr><td colspan="4" class="empty">Niets gevonden in deze periode</td></tr>`}
      </tbody></table></div></div>`;
  $("#fUser").onchange = (e) => { S.act.user = e.target.value; render(); };
  $("#fHours").onchange = (e) => { S.act.hours = +e.target.value; render(); };
  $("#fProb").onchange = (e) => { S.act.problems = e.target.checked; render(); };
}

/* ---------------- SSO-apps (OIDC) ---------------- */
const SSO_APPS = {
  proxmox: { label: "Proxmox VE", redirect: "https://pve.jouwdomein.nl:8006",
    note: "Redirect-URL = het adres waarmee je Proxmox opent, zonder pad.",
    steps: (c, sec) => [["Waar", "Datacenter → Permissions → Realms → Add → OpenID Connect Server"], ["Issuer URL", c.issuer],
      ["Realm", "authelia"], ["Client ID", c.client_id], ["Client Key", sec], ["Username Claim", "Default (subject)"],
      ["Scopes", "openid email profile groups"], ["Autocreate Users", "aan, als Proxmox gebruikers zelf mag aanmaken"]] },
  synology: { label: "Synology DSM", redirect: "https://nas.jouwdomein.nl",
    note: "Redirect-URL = het adres van DSM, zonder pad. DSM 7.2 of nieuwer. DSM maakt gebruikers niet zelf aan: er moet een lokaal account met dezelfde gebruikersnaam bestaan.",
    steps: (c, sec) => [["Waar", "Configuratiescherm → Domein/LDAP → SSO-client"], ["Profiel", "OIDC"], ["Naam", "Authelia"],
      ["Well Known URL", c.discovery], ["Application ID", c.client_id], ["Application Key", sec], ["Redirect URL", c.redirect_uris[0]],
      ["Authorization Scope", "openid profile groups email"], ["Username Claim", "preferred_username"]] },
  nextcloud: { label: "Nextcloud", redirect: "https://cloud.jouwdomein.nl/apps/user_oidc/code",
    note: "Voor de app 'OpenID Connect user backend' (user_oidc). Zet in config.php: 'user_oidc' => ['default_token_endpoint_auth_method' => 'client_secret_post', 'enrich_login_id_token_with_userinfo' => true].",
    steps: (c, sec) => [["Waar", "Instellingen → Beheer → OpenID Connect"], ["Identifier", "Authelia"], ["Client ID", c.client_id],
      ["Client secret", sec], ["Discovery endpoint", c.discovery], ["Scope", "openid email profile"]] },
  grafana: { label: "Grafana", redirect: "https://grafana.jouwdomein.nl/login/generic_oauth",
    note: "Zet dit in grafana.ini onder [auth.generic_oauth].",
    steps: (c, sec) => [["enabled", "true"], ["name", "Authelia"], ["client_id", c.client_id], ["client_secret", sec],
      ["scopes", "openid profile email groups"], ["auth_url", c.authorize], ["token_url", c.token], ["api_url", c.userinfo],
      ["login_attribute_path", "preferred_username"], ["groups_attribute_path", "groups"], ["name_attribute_path", "name"],
      ["use_pkce", "true"], ["auth_style", "InHeader"]] },
  generic: { label: "Andere app (OIDC)", redirect: "https://app.jouwdomein.nl/callback",
    note: "Voor elke app met 'Inloggen met OpenID Connect'. Vul de redirect-URL in die de app zelf aangeeft.",
    steps: (c, sec) => [["Issuer / Discovery URL", c.discovery], ["Client ID", c.client_id], ["Client secret", sec],
      ["Authorization URL", c.authorize], ["Token URL", c.token], ["Userinfo URL", c.userinfo], ["Scopes", "openid profile email groups"],
      ["Redirect-URL", c.redirect_uris.join(", ")]] },
};

async function mfaSso(tabs) {
  const r = await api("/api/oidc");
  actions(`<button class="btn" onclick="render()">↻ Vernieuwen</button><button class="btn primary" id="addSso">+ SSO-app</button>`);
  $("#addSso").onclick = () => ssoModal();
  $("#view").innerHTML = `${tabs}
    <div class="notice info"><b>Eén login voor je apps.</b> Apps met "Inloggen met OpenID Connect" gebruiken hier hetzelfde inlogportaal en dezelfde gebruikers (en tweede factor) als de MFA-hosts. Bij het toevoegen of wijzigen van een app herstart Authelia een paar seconden.</div>
    ${!r.users ? `<div class="notice warn">Er is nog geen gebruiker. Voeg die toe op het tabblad Instellingen.</div>` : ""}
    <div class="card"><div class="card-head"><h3>SSO-apps</h3><span class="badge ${r.health.state === "ok" ? "ok" : r.health.state === "error" ? "bad" : ""}">Authelia: ${esc({ ok: "actief", inactive: "niet actief", error: "fout" }[r.health.state])}</span></div>
      <div class="tablewrap"><table><thead><tr><th>App</th><th>Client-ID</th><th>Uitgever (issuer)</th><th>Niveau</th><th></th></tr></thead><tbody>
      ${r.clients.map((c) => `<tr><td class="fqdn">${esc(c.name)}<div class="sub">${esc((SSO_APPS[c.app] || SSO_APPS.generic).label)}</div></td>
        <td><code>${esc(c.client_id)}</code></td><td><code>${esc(c.issuer)}</code></td>
        <td><span class="badge ${c.policy === "two_factor" ? "ok" : "warn"}">${c.policy === "two_factor" ? "wachtwoord + 2FA" : "alleen wachtwoord"}</span></td>
        <td><div class="actions"><button class="btn small" onclick="ssoInfo('${esc(c.client_id)}')">Instellen</button>
          <button class="btn small" onclick="ssoModal('${esc(c.client_id)}')">Bewerk</button>
          <button class="btn small danger" onclick="ssoDel('${esc(c.client_id)}')">✕</button></div></td></tr>`).join("") || `<tr><td colspan="5" class="empty">Nog geen SSO-apps. <a onclick="ssoModal()">Voeg de eerste toe</a>.</td></tr>`}
      </tbody></table></div></div>`;
}

async function ssoModal(cid = null) {
  const r = await api("/api/oidc");
  const c = cid ? r.clients.find((x) => x.client_id === cid) : null;
  const app0 = c ? c.app : "proxmox";
  openModal(c ? `SSO-app ${c.name}` : "SSO-app toevoegen", `<form id="ssoForm"><div class="form-grid">
      <label class="full">Soort app<select name="app" ${c ? "disabled" : ""}>${Object.entries(SSO_APPS).map(([k, v]) => `<option value="${k}" ${k === app0 ? "selected" : ""}>${esc(v.label)}</option>`).join("")}</select></label>
      <label>Naam<input name="name" value="${esc(c?.name || "")}" required placeholder="Proxmox"></label>
      <label>Client-ID ${c ? "" : "(leeg = automatisch)"}<input name="client_id" value="${esc(c?.client_id || "")}" ${c ? "disabled" : ""} autocomplete="off"></label>
      <label>Inlogportaal van domein<select name="domain">${r.domains.map((d) => `<option ${d === (c?.domain) ? "selected" : ""}>${esc(d)}</option>`).join("")}</select></label>
      <label>Beveiligingsniveau<select name="policy">${Object.entries(r.policies).map(([k, v]) => `<option value="${k}" ${k === (c?.policy || "two_factor") ? "selected" : ""}>${esc(v)}</option>`).join("")}</select></label>
      <label class="full">Redirect-URL('s) <span class="sub">(één per regel)</span><textarea name="redirect_uris" rows="2" required placeholder="${esc(SSO_APPS[app0].redirect)}">${esc((c?.redirect_uris || []).join("\n"))}</textarea></label>
      <p class="sub full" id="ssoNote" style="margin:0">${esc(SSO_APPS[app0].note)}</p>
    </div><p class="err" id="ssoErr"></p>
    <div class="form-foot"><button type="button" class="btn" data-close>Annuleren</button><button class="btn primary">${c ? "Opslaan" : "Toevoegen"}</button></div></form>`);
  const f = $("#ssoForm");
  f.app.onchange = () => { const a = SSO_APPS[f.app.value]; f.redirect_uris.placeholder = a.redirect; $("#ssoNote").textContent = a.note; if (!f.name.value) f.name.placeholder = a.label; };
  f.addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = { name: f.name.value, domain: f.domain.value, policy: f.policy.value, redirect_uris: f.redirect_uris.value };
    try {
      if (c) { await api(`/api/oidc/clients/${encodeURIComponent(c.client_id)}`, { method: "PUT", body }); closeModal(); toast("Opgeslagen", "ok"); render(); }
      else {
        const res = await api("/api/oidc/clients", { method: "POST", body: { ...body, client_id: f.client_id.value, app: f.app.value } });
        closeModal(); render(); ssoInfo(res.client.client_id, res.secret, res.client);
      }
    } catch (err) { $("#ssoErr").textContent = err.message; }
  });
}

async function ssoInfo(cid, secret = null, client = null) {
  const c = client || (await api("/api/oidc")).clients.find((x) => x.client_id === cid);
  if (!c) return;
  const a = SSO_APPS[c.app] || SSO_APPS.generic;
  const NOSECRET = "Alleen zichtbaar bij het aanmaken. Maak een nieuw geheim.";
  const rows = a.steps(c, secret || NOSECRET);
  openModal(`${c.name} instellen`, `
    ${secret ? `<div class="notice warn"><b>Bewaar dit geheim nu.</b> Het wordt maar één keer getoond en daarna niet meer opgeslagen. Kwijt? Maak dan een nieuw geheim.</div>` : `<div class="notice info">Het geheim is niet meer in te zien. Maak zo nodig een nieuw geheim; de app moet dan opnieuw worden ingesteld.</div>`}
    <p class="sub" style="margin-top:0">${esc(a.note)}</p>
    <div class="tablewrap"><table><tbody>${rows.map(([k, v]) => `<tr><td class="sub" style="white-space:nowrap">${esc(k)}</td><td><code style="word-break:break-all">${esc(v)}</code></td>
      <td>${k === "Waar" || v === NOSECRET ? "" : `<button class="btn small" data-copy="${esc(v)}">Kopieer</button>`}</td></tr>`).join("")}</tbody></table></div>
    <div class="form-foot"><button class="btn" id="ssoRot">Nieuw geheim maken</button><button class="btn primary" data-close>Klaar</button></div>`);
  $$("[data-copy]").forEach((b) => b.onclick = () => copyText(b.dataset.copy, b));
  $("#ssoRot").onclick = async () => {
    if (!confirm("Een nieuw geheim maken? Het oude werkt dan niet meer en de app moet opnieuw worden ingesteld.")) return;
    try { const r = await api(`/api/oidc/clients/${encodeURIComponent(c.client_id)}/secret`, { method: "POST" }); ssoInfo(c.client_id, r.secret, c); }
    catch (e) { toast(e.message, "bad"); }
  };
}

async function ssoDel(cid) {
  if (!confirm(`SSO-app ${cid} verwijderen? Inloggen met Authelia werkt dan niet meer in die app.`)) return;
  try { await api(`/api/oidc/clients/${encodeURIComponent(cid)}`, { method: "DELETE" }); toast("Verwijderd", "ok"); render(); } catch (e) { toast(e.message, "bad"); }
}

async function unban(kind, value) {
  if (!confirm(`Blokkade van ${value} opheffen?`)) return;
  try { const r = await api("/api/mfa/unban", { method: "POST", body: { kind, value } }); toast(r.result, "ok"); render(); } catch (e) { toast(e.message, "bad"); }
}

async function mfaSettings(m, tabs) {
  const st = m.settings;
  actions(`<button class="btn" onclick="render()">↻ Vernieuwen</button><button class="btn primary" id="addUser">+ Gebruiker</button>`);
  $("#addUser").onclick = () => userModal();
  const hb = { ok: "ok", inactive: "", error: "bad" }[m.health.state];
  const via = (e) => `<span class="badge ${VIA[e || "direct"][1]}">${VIA[e || "direct"][0]}</span>`;
  $("#view").innerHTML = `${tabs}
    ${m.mail_problem ? `<div class="notice bad"><b>Mail met codes komt niet aan</b> (${fmtTime(m.mail_problem.time)}): <code>${esc(m.mail_problem.error || "")}</code> — zie Inlogactiviteit.</div>` : ""}
    <div class="card"><div class="card-head"><h3>Status</h3><span class="badge ${hb}">${esc({ ok: "actief", inactive: "niet actief", error: "fout" }[m.health.state])}</span></div>
      <div class="card-body kv">
        <div>Authelia</div><div>${esc(m.health.detail)}</div>
        <div>Inlogportalen</div><div>${m.portals.map((p) => `<a href="https://${esc(p.fqdn)}" target="_blank" rel="noopener">${esc(p.fqdn)}</a> ${via(p.expose)}`).join("<br>") || '<span class="sub">ontstaan vanzelf zodra een host MFA gebruikt</span>'}</div>
        <div>Beschermde hosts</div><div>${m.hosts.map((h) => `${esc(h.fqdn)}${h.bypass ? ` <span class="sub">(zonder MFA: ${esc(h.bypass)})</span>` : ""}${h.cf_access ? ' <span class="badge warn">ook CF Access</span>' : ""}`).join("<br>") || '<span class="sub">nog geen — zet MFA aan bij een host</span>'}</div>
        <div>Afgelopen 24 uur</div><div>${m.problems_24h ? `<a onclick="S.mfaTab='activity';S.act.problems=true;render()">${m.problems_24h} probleem/problemen bekijken</a>` : '<span class="sub">geen problemen</span>'}${m.active_bans ? ` · <span class="badge warn">${m.active_bans} actieve blokkade(s)</span>` : ""}</div>
        <div>Mail</div><div>${st.smtp_host ? `via ${esc(st.smtp_host)}` : '<span class="badge warn">geen SMTP</span> <span class="sub">bevestigingscodes staan onder Meldingen</span>'}</div>
      </div></div>

    <div class="card"><div class="card-head"><h3>Gebruikers</h3><span class="sub">Loggen in op het portaal; koppelen daar zelf hun authenticator-app of passkey</span></div>
      <div class="tablewrap"><table><thead><tr><th>Gebruiker</th><th>E-mail</th><th>Tweede factor</th><th>Status</th><th></th></tr></thead><tbody>
      ${m.users.map((u) => `<tr class="${u.disabled ? "off" : ""}"><td class="fqdn">${esc(u.username)}<div class="sub">${esc(u.displayname)}</div></td><td>${esc(u.email)}</td>
        <td>${u.methods.totp ? '<span class="badge ok">app (TOTP)</span> ' : ""}${u.methods.webauthn ? `<span class="badge ok">${u.methods.webauthn}× passkey/sleutel</span>` : ""}${!u.methods.totp && !u.methods.webauthn ? '<span class="sub">nog niets gekoppeld</span>' : ""}</td>
        <td>${u.disabled ? '<span class="badge">uit</span>' : '<span class="badge ok">actief</span>'}</td>
        <td><div class="actions">
          <button class="btn small" onclick="userModal('${esc(u.username)}')">Bewerk</button>
          <button class="btn small" onclick="resetMfa('${esc(u.username)}')" title="Gekoppelde app en sleutels wissen">2FA resetten</button>
          <button class="btn small danger" onclick="delUser('${esc(u.username)}')">✕</button></div></td></tr>`).join("") || `<tr><td colspan="5" class="empty">Nog geen gebruikers. <a onclick="userModal()">Voeg jezelf toe</a>.</td></tr>`}
      </tbody></table></div></div>

    <form class="card" id="lanForm"><div class="card-head"><h3>Vertrouwd LAN</h3><span class="sub">Vanaf deze netwerken is geen MFA nodig</span></div>
      <div class="card-body form-grid">
        <label>Vertrouwde netwerken<input name="trusted_lan" value="${esc(st.trusted_lan)}" placeholder="192.168.2.0/24"></label>
        <label>Uitzonderingen (wél MFA)<input name="trusted_exclude" value="${esc(st.trusted_exclude)}" placeholder="192.168.2.1/32"></label>
        <p class="sub full" style="margin:0">Gast- en IoT-netwerk horen hier niet bij. Laat het IP van de router als uitzondering staan: verkeer dat via de router "terugkeert" (hairpin-NAT) komt van dat adres. Thuis werkt dit alleen als je naam lokaal naar de proxy wijst (MikroTik: <i>IP → DNS → Static</i>); via Cloudflare ziet de proxy je publieke IP.</p>
        <label>Naam van het inlogportaal<div class="hostline"><input name="mfa_portal_sub" value="${esc(st.mfa_portal_sub)}"><span>.jouwdomein</span></div></label>
        <div class="form-foot full" style="margin:0"><button class="btn primary">Opslaan</button></div>
      </div></form>

    <form class="card" id="sessForm"><div class="card-head"><h3>Sessie &amp; beveiliging</h3></div>
      <div class="card-body form-grid">
        <label>Ingelogd blijven (uren)<input name="sess_expiration_h" type="number" min="1" value="${esc(st.sess_expiration_h)}"></label>
        <label>Uitloggen na inactiviteit (minuten)<input name="sess_inactivity_m" type="number" min="5" value="${esc(st.sess_inactivity_m)}"></label>
        <label>"Onthoud mij" (dagen, 0 = uit)<input name="sess_remember_d" type="number" min="0" value="${esc(st.sess_remember_d)}"></label>
        <label>Max. mislukte pogingen<input name="reg_max_retries" type="number" min="1" value="${esc(st.reg_max_retries)}"></label>
        <label>…binnen (minuten)<input name="reg_find_m" type="number" min="1" value="${esc(st.reg_find_m)}"></label>
        <label>Daarna geblokkeerd (minuten)<input name="reg_ban_m" type="number" min="1" value="${esc(st.reg_ban_m)}"></label>
        <label>Geldigheid code per mail (minuten)<input name="code_lifespan_m" type="number" min="1" max="60" value="${esc(st.code_lifespan_m)}"></label>
        <div class="form-foot full" style="margin:0"><button class="btn primary">Opslaan</button></div>
      </div></form>

    <form class="card" id="mailForm"><div class="card-head"><h3>Mail (SMTP)</h3><span class="sub">Voor bevestigingscodes bij het koppelen van een app of sleutel</span></div>
      <div class="card-body form-grid">
        <label>SMTP-server<input name="smtp_host" value="${esc(st.smtp_host)}" placeholder="mail.jouwdomein.nl"></label>
        <div class="form-grid" style="grid-template-columns:1fr 1fr;gap:10px">
          <label>Poort<input name="smtp_port" type="number" value="${esc(st.smtp_port)}"></label>
          <label>Beveiliging<select name="smtp_security">
            <option value="starttls" ${st.smtp_security === "starttls" ? "selected" : ""}>STARTTLS (587)</option>
            <option value="tls" ${st.smtp_security === "tls" ? "selected" : ""}>SSL/TLS (465)</option>
            <option value="none" ${st.smtp_security === "none" ? "selected" : ""}>Geen (25, alleen intern)</option></select></label>
        </div>
        <label>Gebruikersnaam<input name="smtp_user" value="${esc(st.smtp_user)}" autocomplete="off"></label>
        <label>Wachtwoord<input name="smtp_pass" type="password" autocomplete="new-password" placeholder="${st.smtp_pass_set ? "•••••••• (ongewijzigd)" : ""}"></label>
        <label>Afzender<input name="smtp_sender" value="${esc(st.smtp_sender)}" placeholder="Homelab Proxy <noreply@jouwdomein.nl>"></label>
        <label>HELO-naam (optioneel)<input name="smtp_identifier" value="${esc(st.smtp_identifier)}" placeholder="proxy.jouwdomein.nl"></label>
        <div class="form-foot full" style="margin:0;justify-content:space-between;flex-wrap:wrap">
          <div class="hostline" style="gap:8px"><input id="testTo" placeholder="testadres@…" value="${esc(m.users[0]?.email || "")}" style="min-width:220px"><button type="button" class="btn" id="testMail">Testmail versturen</button></div>
          <button class="btn primary">Opslaan</button>
        </div>
      </div></form>

    <div class="card"><div class="card-head"><h3>Meldingen</h3><button class="btn small" id="loadNotif">Toon laatste</button></div>
      <div class="card-body"><p class="sub" style="margin-top:0">Zonder SMTP schrijft Authelia de bevestigingscodes hierheen in plaats van te mailen.</p><pre class="code" id="notif" style="display:none"></pre></div></div>`;

  const save = (form, keys) => form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = {}; keys.forEach((k) => { body[k] = form[k].value; });
    try { await api("/api/mfa/settings", { method: "PUT", body }); toast("Opgeslagen", "ok"); render(); } catch (err) { toast(err.message, "bad"); }
  });
  save($("#lanForm"), ["trusted_lan", "trusted_exclude", "mfa_portal_sub"]);
  save($("#sessForm"), ["sess_expiration_h", "sess_inactivity_m", "sess_remember_d", "reg_max_retries", "reg_find_m", "reg_ban_m", "code_lifespan_m"]);
  save($("#mailForm"), ["smtp_host", "smtp_port", "smtp_security", "smtp_user", "smtp_pass", "smtp_sender", "smtp_identifier"]);
  $("#testMail").onclick = async () => {
    toast("Testmail versturen… (sla wijzigingen eerst op)");
    try { const r = await api("/api/mfa/testmail", { method: "POST", body: { to: $("#testTo").value } }); toast(r.result, "ok"); } catch (err) { toast(err.message, "bad"); }
  };
  $("#loadNotif").onclick = async () => {
    const t = await api("/api/mfa/notifications");
    $("#notif").style.display = ""; $("#notif").textContent = t || "Nog geen meldingen.";
    $("#notif").scrollTop = $("#notif").scrollHeight;
  };
}

async function userModal(username = null) {
  const m = await api("/api/mfa");
  const u = username ? m.users.find((x) => x.username === username) : null;
  openModal(u ? `Gebruiker ${u.username}` : "Gebruiker toevoegen", `<form id="userForm"><div class="form-grid">
      <label>Gebruikersnaam<input name="username" value="${esc(u?.username || "")}" ${u ? "disabled" : "required"} autocomplete="off"></label>
      <label>Weergavenaam<input name="displayname" value="${esc(u?.displayname || "")}"></label>
      <label class="full">E-mail (voor bevestigingscodes)<input name="email" type="email" value="${esc(u?.email || "")}" required></label>
      <label>Wachtwoord ${u ? "(leeg = ongewijzigd)" : ""}<input name="password" type="password" autocomplete="new-password" ${u ? "" : "required"} minlength="10"></label>
      <label>Herhaal wachtwoord<input name="password2" type="password" autocomplete="new-password"></label>
      ${u ? `<label class="check full"><input type="checkbox" name="disabled" ${u.disabled ? "checked" : ""}> Uitgeschakeld</label>` : ""}
      <p class="sub full" style="margin:0">Minimaal 10 tekens. Na de eerste login op het portaal koppelt de gebruiker een authenticator-app (bijv. Microsoft/Google Authenticator, Bitwarden) of passkey/YubiKey.</p>
    </div><p class="err" id="userErr"></p>
    <div class="form-foot"><button type="button" class="btn" data-close>Annuleren</button><button class="btn primary">${u ? "Opslaan" : "Toevoegen"}</button></div></form>`);
  $("#userForm").addEventListener("submit", async (e) => {
    e.preventDefault(); const f = e.target;
    if (f.password.value !== f.password2.value) { $("#userErr").textContent = "Wachtwoorden zijn niet gelijk"; return; }
    const body = { displayname: f.displayname.value, email: f.email.value, password: f.password.value || null };
    try {
      if (u) await api(`/api/mfa/users/${encodeURIComponent(u.username)}`, { method: "PUT", body: { ...body, disabled: f.disabled.checked } });
      else await api("/api/mfa/users", { method: "POST", body: { ...body, username: f.username.value } });
      closeModal(); toast("Opgeslagen", "ok"); render();
    } catch (err) { $("#userErr").textContent = err.message; }
  });
}
async function resetMfa(user) {
  if (!confirm(`Gekoppelde authenticator-app en passkeys van ${user} wissen?\nBij de volgende login koppelt ${user} opnieuw een tweede factor.`)) return;
  try { const r = await api(`/api/mfa/users/${encodeURIComponent(user)}/reset`, { method: "POST" }); toast(r.result, "ok"); render(); } catch (e) { toast(e.message, "bad"); }
}
async function delUser(user) {
  if (!confirm(`Gebruiker ${user} verwijderen?`)) return;
  try { await api(`/api/mfa/users/${encodeURIComponent(user)}`, { method: "DELETE" }); toast("Verwijderd", "ok"); render(); } catch (e) { toast(e.message, "bad"); }
}

const CC = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW".split(" ");
let _cn; const cname = (c) => { try { _cn = _cn || new Intl.DisplayNames(["nl"], { type: "region" }); return _cn.of(c) || c; } catch (e) { return c; } };
const flag = (c) => c && c.length === 2 ? String.fromCodePoint(...[...c.toUpperCase()].map((x) => 127397 + x.charCodeAt(0))) : "";

VIEWS.security = async () => {
  const r = await api("/api/security");
  const s = r.settings, g = r.gate;
  actions(`<button class="btn" onclick="render()">↻ Vernieuwen</button>`);
  const cs = g.up ? g.crowdsec : null;
  const comm = cs ? Object.entries(cs.by_origin || {}).filter(([o]) => ["capi", "lists"].includes(o)).reduce((a, [, n]) => a + n, 0) : 0;
  const local = cs ? (cs.ips - comm) + cs.ranges : 0;
  const blocked = g.up ? Object.entries(g.counts || {}).filter(([k]) => !["toegestaan", "docker-ip"].includes(k)).reduce((a, [, n]) => a + n, 0) : 0;
  $("#view").innerHTML = `
    ${r.warnings.map((w) => `<div class="notice warn">${esc(w)}</div>`).join("")}
    <div class="card"><div class="card-head"><h3>Status</h3>
        <label class="switch"><input type="checkbox" id="secOn" ${s.enabled ? "checked" : ""}><span></span> <b>${s.enabled ? "Beveiliging staat aan" : "Beveiliging staat uit"}</b></label></div>
      <div class="card-body kv">
        <div>Gate (controle per verzoek)</div><div>${g.up ? '<span class="badge ok">draait</span>' : `<span class="badge bad">niet bereikbaar</span> <span class="sub">${esc(g.error || "")}</span>`}${g.up ? ` <span class="sub">· sinds start ${blocked} geblokkeerd, ${(g.counts || {}).toegestaan || 0} toegestaan</span>` : ""}</div>
        <div>CrowdSec</div><div>${r.crowdsec.up ? '<span class="badge ok">draait</span>' : '<span class="badge bad">niet bereikbaar</span>'}
          ${cs ? ` <span class="sub">· ${local} eigen blokkade(s) · ${comm.toLocaleString("nl-NL")} uit de community-lijst${cs.synced ? ` · bijgewerkt ${ago(cs.synced)}` : ""}</span>` : ""}
          ${cs && cs.error ? `<div class="sub" style="color:var(--bad)">${esc(cs.error)}</div>` : ""}${cs && !cs.key_set ? '<div class="sub" style="color:var(--bad)">CROWDSEC_BOUNCER_KEY ontbreekt in .env</div>' : ""}</div>
        <div>Blacklists</div><div>${Object.entries(g.lists || {}).map(([k, n]) => `${esc(k)} <span class="sub">(${n.toLocaleString("nl-NL")})</span>`).join(" · ") || '<span class="sub">geen geladen</span>'}</div>
        <div>Landendatabase</div><div>${g.geo && g.geo.loaded ? `<span class="badge ok">geladen</span> <span class="sub">${esc((g.geo.path || "").includes("dbip") ? "DB-IP Lite — IP Geolocation by DB-IP (db-ip.com)" : "GeoLite2 via CrowdSec")}</span>` : '<span class="sub">nog niet beschikbaar: wordt binnen een uur na het opstarten opgehaald, of klik bij Blacklists op "Nu bijwerken"</span>'}</div>
      </div></div>

    <form class="card" id="ccForm"><div class="card-head"><h3>Landblokkering</h3></div><div class="card-body" style="display:grid;gap:12px">
      <div class="via" style="grid-template-columns:repeat(3,1fr)">
        <label class="via-opt"><input type="radio" name="mode" value="off" ${s.country_mode === "off" ? "checked" : ""}><b>Uit</b><span>Alle landen toegestaan</span></label>
        <label class="via-opt"><input type="radio" name="mode" value="block" ${s.country_mode === "block" ? "checked" : ""}><b>Deze landen blokkeren</b><span>Alles toegestaan, behalve de gekozen landen</span></label>
        <label class="via-opt"><input type="radio" name="mode" value="allow" ${s.country_mode === "allow" ? "checked" : ""}><b>Alleen deze landen</b><span>Alles geblokkeerd, behalve de gekozen landen (strengst)</span></label>
      </div>
      <div class="chips" id="ccChips"></div>
      <div class="hostline" style="gap:8px;flex-wrap:wrap">
        <select id="ccAdd" style="max-width:260px"><option value="">+ Land toevoegen…</option>${CC.map((c) => [c, cname(c)]).sort((a, b) => a[1].localeCompare(b[1], "nl")).map(([c, n]) => `<option value="${c}">${flag(c)} ${esc(n)}</option>`).join("")}</select>
        <button type="button" class="btn small" id="ccEU">+ Europa (EU, EER, VK, CH)</button>
        <button type="button" class="btn small" id="ccClear">Leegmaken</button>
      </div>
      <label class="check"><input type="checkbox" name="allow_unknown" ${s.allow_unknown ? "checked" : ""}> Bij "Alleen deze landen": adressen waarvan het land onbekend is toch toestaan</label>
      <p class="sub" style="margin:0">Je vertrouwde LAN (pagina MFA-login) en de lijst "Altijd toestaan" gaan altijd voor. Let op: zet je eigen land er altijd bij als je "Alleen deze landen" kiest, en denk aan buitenlandse vakanties.</p>
      <div class="form-foot" style="margin:0"><button class="btn primary">Opslaan</button></div></div></form>

    <form class="card" id="listForm"><div class="card-head"><h3>Blacklists</h3><button type="button" class="btn small" id="updLists">↻ Nu bijwerken</button></div><div class="card-body" style="display:grid;gap:10px">
      <label class="check"><input type="checkbox" name="crowdsec" ${s.crowdsec ? "checked" : ""}> <b>CrowdSec</b> — eigen detecties + gedeelde community-blacklist (aanbevolen)</label>
      ${r.lists.map((l) => `<label class="check"><input type="checkbox" name="list" value="${l.key}" ${l.enabled ? "checked" : ""}> <span><b>${esc(l.name)}</b> — ${esc(l.desc)} <span class="sub">${l.entries ? `${l.entries.toLocaleString("nl-NL")} netwerken, bijgewerkt ${ago(l.updated)}` : "nog niet gedownload"}</span></span></label>`).join("")}
      <p class="sub" style="margin:0">Lijsten worden dagelijks bijgewerkt. Privé-adressen in een lijst worden altijd genegeerd.</p>
      <div class="form-foot" style="margin:0"><button class="btn primary">Opslaan</button></div></div></form>

    <form class="card" id="ownForm"><div class="card-head"><h3>Eigen lijsten</h3></div><div class="card-body form-grid">
      <label>Altijd toestaan (IP's of netwerken)<textarea name="allow" rows="4" placeholder="bijv. je werk-IP 84.12.34.56">${esc(s.allow.join("\n"))}</textarea></label>
      <label>Altijd blokkeren<textarea name="deny" rows="4" placeholder="bijv. 45.148.10.0/24">${esc(s.deny.join("\n"))}</textarea></label>
      <div class="form-foot full" style="margin:0"><button class="btn primary">Opslaan</button></div></div></form>

    <div class="card"><div class="card-head"><h3>Per host</h3><span class="sub">Zet de beveiliging uit voor een host die er last van heeft</span></div>
      <div class="tablewrap"><table><tbody>${r.hosts.map((h) => `<tr><td>${esc(h.fqdn)}${h.system ? ' <span class="badge ok">MFA-portaal</span>' : ""}</td>
        <td><div class="actions"><label class="switch small"><input type="checkbox" ${h.shield || h.system ? "checked" : ""} ${h.system ? "disabled" : ""} onchange="secHost(${h.id}, this.checked)"><span></span></label></div></td></tr>`).join("") || `<tr><td class="empty">Geen hosts</td></tr>`}</tbody></table></div></div>

    <div class="card"><div class="card-head"><h3>IP opzoeken</h3><span class="sub">Zou dit adres worden geblokkeerd, en waarom?</span></div>
      <div class="card-body"><div class="hostline" style="gap:8px"><input id="lkIp" placeholder="bijv. 185.220.101.4" style="max-width:260px"><button class="btn" id="lkBtn">Opzoeken</button></div><div id="lkRes" style="margin-top:10px"></div></div></div>

    <div class="card" id="statsCard"><div class="card-head"><h3>Statistieken</h3><span class="sub">Geblokkeerde verzoeken</span></div><div class="empty">Laden…</div></div>

    <div class="card" id="blocksCard"><div class="card-head"><h3>Recent geblokkeerd</h3><span class="sub">Door de gate, met reden</span></div><div class="empty">Laden…</div></div>
    <div class="card" id="alertsCard"><div class="card-head"><h3>Detecties door CrowdSec</h3><span class="sub">Aanvallen die jouw CrowdSec zelf herkende (72 uur)</span></div><div class="empty">Laden…</div></div>`;

  // status-schakelaar
  $("#secOn").onchange = async (e) => {
    const on = e.target.checked;
    if (on && !confirm("Beveiliging aanzetten?\nVerzoeken van buiten worden dan gecontroleerd tegen CrowdSec, de blacklists en je landinstellingen. Je vertrouwde LAN wordt nooit geblokkeerd.")) { e.target.checked = false; return; }
    try { await api("/api/security", { method: "PUT", body: { enabled: on } }); toast(on ? "Beveiliging staat aan" : "Beveiliging staat uit", "ok"); render(); } catch (err) { toast(err.message, "bad"); e.target.checked = !on; }
  };
  // landen
  let sel = [...s.countries];
  const drawCc = () => {
    $("#ccChips").innerHTML = sel.map((c) => `<span class="chip on">${flag(c)} ${esc(cname(c))} <a onclick="return false" data-rm="${c}" style="color:var(--muted);margin-left:4px">✕</a></span>`).join("") || '<span class="sub">Nog geen landen gekozen</span>';
    $$("#ccChips [data-rm]").forEach((a) => a.addEventListener("click", () => { sel = sel.filter((x) => x !== a.dataset.rm); drawCc(); }));
  };
  drawCc();
  $("#ccAdd").onchange = (e) => { if (e.target.value && !sel.includes(e.target.value)) sel.push(e.target.value); e.target.value = ""; drawCc(); };
  $("#ccEU").onclick = () => { r.europe.forEach((c) => { if (!sel.includes(c)) sel.push(c); }); drawCc(); };
  $("#ccClear").onclick = () => { sel = []; drawCc(); };
  $("#ccForm").addEventListener("submit", async (e) => {
    e.preventDefault(); const f = e.target;
    const mode = f.querySelector("input[name=mode]:checked").value;
    if (mode === "allow" && !sel.includes("NL") && !confirm("Nederland staat niet in de lijst. Weet je zeker dat je bezoekers uit Nederland wilt blokkeren?")) return;
    try { await api("/api/security", { method: "PUT", body: { country_mode: mode, countries: sel, allow_unknown: f.allow_unknown.checked } }); toast("Opgeslagen", "ok"); render(); } catch (err) { toast(err.message, "bad"); }
  });
  // lijsten
  $("#listForm").addEventListener("submit", async (e) => {
    e.preventDefault(); const f = e.target;
    try { await api("/api/security", { method: "PUT", body: { crowdsec: f.crowdsec.checked, lists: $$("input[name=list]:checked", f).map((x) => x.value) } }); toast("Opgeslagen — lijsten worden gedownload", "ok"); setTimeout(render, 3000); } catch (err) { toast(err.message, "bad"); }
  });
  $("#updLists").onclick = async () => { toast("Bijwerken…"); try { const x = await api("/api/security/update-lists", { method: "POST" }); x.result.forEach((m) => toast(m)); render(); } catch (err) { toast(err.message, "bad"); } };
  $("#ownForm").addEventListener("submit", async (e) => {
    e.preventDefault(); const f = e.target;
    try { await api("/api/security", { method: "PUT", body: { allow: f.allow.value, deny: f.deny.value } }); toast("Opgeslagen", "ok"); render(); } catch (err) { toast(err.message, "bad"); }
  });
  // opzoeken
  $("#lkBtn").onclick = async () => {
    try {
      const x = await api(`/api/security/lookup?ip=${encodeURIComponent($("#lkIp").value)}`);
      $("#lkRes").innerHTML = `${flag(x.country)} ${esc(x.country ? cname(x.country) : "land onbekend")} — ${x.blocked ? `<span class="badge bad">geblokkeerd</span> ${esc(x.category)}: ${esc(x.reason)}` : `<span class="badge ok">toegestaan</span>${x.lan ? " (LAN)" : x.allowlisted ? " (altijd toestaan)" : ""}`}`;
    } catch (err) { $("#lkRes").innerHTML = `<span style="color:var(--bad)">${esc(err.message)}</span>`; }
  };
  // statistieken
  api("/api/security/stats").then((st) => {
    const max = Math.max(1, ...st.hours.map((h) => h.n));
    const bars = st.hours.map((h) => `<span style="flex:1;display:flex;align-items:flex-end;height:60px" title="${esc(new Date(h.hour * 1000).toLocaleString("nl-NL", { weekday: "short", hour: "2-digit", minute: "2-digit" }))}: ${h.n} geblokkeerd"><span style="width:100%;height:${h.n ? Math.max(4, Math.round(h.n / max * 60)) : 1}px;background:${h.n ? "var(--bad)" : "var(--line)"};border-radius:2px"></span></span>`).join("");
    const ctry = (a) => a.map((c) => `${flag(c.key)} ${esc(cname(c.key))} <span class="sub">(${c.n.toLocaleString("nl-NL")})</span>`).join(" · ") || '<span class="sub">–</span>';
    $("#statsCard").innerHTML = `<div class="card-head"><h3>Statistieken</h3><span class="sub">Geblokkeerde verzoeken door de gate${st.since ? ", sinds " + esc(new Date(st.since * 3600 * 1000).toLocaleDateString("nl-NL")) : ""}</span></div>
      <div class="card-body">
        <div class="stats" style="margin-bottom:12px"><div class="stat"><div class="v">${st.total_24h.toLocaleString("nl-NL")}</div><div class="l">Laatste 24 uur</div></div>
          <div class="stat"><div class="v">${st.total_7d.toLocaleString("nl-NL")}</div><div class="l">Laatste 7 dagen</div></div></div>
        <div style="display:flex;gap:2px">${bars}</div>
        <div class="sub" style="display:flex;justify-content:space-between;margin:4px 0 12px"><span>24 uur geleden</span><span>nu</span></div>
        <div class="kv"><div>Top landen (24 uur)</div><div>${ctry(st.countries_24h)}</div><div>Top landen (7 dagen)</div><div>${ctry(st.countries_7d)}</div></div>
      </div>
      ${st.categories.length ? `<div class="tablewrap"><table><thead><tr><th>Reden</th><th>24 uur</th><th>7 dagen</th></tr></thead><tbody>${st.categories.map((c) => `<tr><td><span class="badge bad">${esc(c.key)}</span></td><td>${c.h24.toLocaleString("nl-NL")}</td><td>${c.d7.toLocaleString("nl-NL")}</td></tr>`).join("")}</tbody></table></div>` : '<div class="card-body sub">Nog geen geblokkeerde verzoeken geteld. Nieuwe blokkades verschijnen hier binnen een minuut.</div>'}`;
  }).catch(() => { $("#statsCard").remove(); });
  // recent geblokkeerd + detecties (los laden)
  api("/api/security/blocks").then((b) => {
    $("#blocksCard").innerHTML = `<div class="card-head"><h3>Recent geblokkeerd</h3><span class="sub">Door de gate, met reden</span></div>
      <div class="tablewrap"><table class="acttable"><thead><tr><th>Tijd</th><th>Bezoeker</th><th>Waar</th><th>Reden</th><th></th></tr></thead><tbody>
      ${b.blocks.slice(0, 100).map((x) => `<tr><td class="sub" style="white-space:nowrap">${fmtTime(new Date(x.time * 1000).toISOString())}</td>
        <td><code>${esc(x.ip)}</code><div class="sub">${flag(x.country)} ${esc(x.country ? cname(x.country) : "")}</div></td>
        <td>${esc(x.host)}<div class="sub" style="word-break:break-all">${esc(x.path)}</div></td>
        <td><span class="badge bad">${esc(x.category)}</span> <span class="sub">${esc(x.reason)}</span></td>
        <td><div class="actions">${x.category === "CrowdSec" ? `<button class="btn small" onclick="secUnban('${esc(x.ip)}')">Deblokkeren</button>` : ""}<button class="btn small" onclick="secAllow('${esc(x.ip)}')" title="Zet op 'Altijd toestaan'">Toestaan</button></div></td></tr>`).join("") || `<tr><td colspan="5" class="empty">Nog niets geblokkeerd</td></tr>`}
      </tbody></table></div>`;
  });
  api("/api/security/alerts").then((a) => {
    $("#alertsCard").innerHTML = `<div class="card-head"><h3>Detecties door CrowdSec</h3><span class="sub">Aanvallen die jouw CrowdSec zelf herkende (72 uur)</span></div>
      ${a.error ? `<div class="card-body"><div class="notice warn" style="margin:0">${esc(a.error)}</div></div>` : ""}
      <div class="tablewrap"><table class="acttable"><thead><tr><th>Tijd</th><th>Aanvaller</th><th>Wat</th><th>Blokkade</th><th></th></tr></thead><tbody>
      ${a.alerts.map((x) => `<tr><td class="sub" style="white-space:nowrap">${fmtTime(x.time)}</td>
        <td><code>${esc(x.ip || "")}</code><div class="sub">${flag(x.country)} ${esc(x.country ? cname(x.country) : "")} ${esc(x.as || "")}</div></td>
        <td>${esc((x.scenario || "").replace("crowdsecurity/", ""))}<div class="sub">${x.events || 0} verzoeken</div></td>
        <td>${x.decisions.length ? x.decisions.map((d) => `<span class="badge bad">${esc(d.type)} ${esc(d.duration || "")}</span>`).join(" ") : '<span class="sub">verlopen/opgeheven</span>'}</td>
        <td><div class="actions">${x.decisions.length ? `<button class="btn small" onclick="secUnban('${esc(x.ip)}')">Deblokkeren</button>` : ""}</div></td></tr>`).join("") || `<tr><td colspan="5" class="empty">Geen detecties</td></tr>`}
      </tbody></table></div>`;
  });
};
async function secHost(id, on) { try { await api(`/api/security/hosts/${id}`, { method: "PUT", body: { shield: on } }); toast("Opgeslagen", "ok"); } catch (e) { toast(e.message, "bad"); } }
async function secUnban(ip) {
  if (!confirm(`CrowdSec-blokkade van ${ip} opheffen?`)) return;
  try { const r = await api("/api/security/unban", { method: "POST", body: { ip } }); toast(r.result, "ok"); render(); } catch (e) { toast(e.message, "bad"); }
}
async function secAllow(ip) {
  if (!confirm(`${ip} op de lijst "Altijd toestaan" zetten? Dit adres wordt dan nooit meer geblokkeerd.`)) return;
  try { await api("/api/security/allow", { method: "POST", body: { ip } }); toast("Toegevoegd", "ok"); render(); } catch (e) { toast(e.message, "bad"); }
}

VIEWS.system = async () => {
  const [st, tr, o] = await Promise.all([api("/api/settings"), api("/api/traefik/status"), api("/api/overview")]);
  const [up, bk, im] = await Promise.all([api("/api/system/update").catch(() => null), api("/api/backups").catch(() => null), api("/api/system/images").catch(() => null)]);
  actions(`<button class="btn" id="cTest">Test Cloudflare</button><button class="btn" id="tTest">Test TransIP</button><button class="btn" id="showCfg">Bekijk Traefik-config</button>`);
  $("#cTest").onclick = async () => { try { const r = await api("/api/settings/test-cloudflare", { method: "POST" }); toast(`✓ Cloudflare OK — ${r.zones.length} zone(s)${r.tunnel ? `, tunnel: ${r.tunnel}` : ""}`, "ok"); } catch (e) { toast(e.message, "bad"); } };
  $("#tTest").onclick = async () => { try { const r = await api("/api/settings/test-transip", { method: "POST" }); toast(`✓ TransIP OK — ${r.domains.length} domeinen`, "ok"); } catch (e) { toast(e.message, "bad"); } };
  $("#showCfg").onclick = async () => openModal("managed.yml (gegenereerd)", `<pre class="code">${esc(await api("/api/traefik/config"))}</pre>`);
  const bad = tr.routers.filter((r) => r.status !== "enabled" || r.errors.length);
  $("#view").innerHTML = `
    ${up && bk ? updateCard(up) + (im ? imagesCard(im, up, bk) : "") + backupCard(bk, up) : ""}
    <div class="card"><div class="card-head"><h3>Status</h3></div><div class="card-body kv">
      <div>Versie</div><div>Homelab Proxy <b>${esc(o.version || "?")}</b></div>
      <div>Traefik</div><div>${tr.up ? '<span class="badge ok">draait</span>' : `<span class="badge bad">niet bereikbaar</span> <span class="sub">${esc(tr.error || "")}</span>`}</div>
      <div>Publiek IP</div><div>${esc(o.public_ip || "–")}</div>
      <div>Laatste DNS-sync</div><div>${ago(o.dns_last_run)}<div class="sub">${(o.dns_last_result || []).map(esc).join("<br>")}</div></div>
      <div>TransIP-login</div><div>${esc(st.transip_login || "–")} ${st.transip_key_present ? '<span class="badge ok">key aanwezig</span>' : '<span class="badge bad">key ontbreekt</span>'} ${st.transip_read_only ? '<span class="badge warn">read-only</span>' : ""}</div>
      <div>Dashboard toegestaan vanaf</div><div>${st.allowed_nets.map((n) => `<code>${esc(n)}</code>`).join(" ")}</div>
      <div>Intervallen</div><div>health ${st.intervals.health}s · Proxmox ${st.intervals.pve}s · DNS ${st.intervals.ddns}s</div>
    </div></div>
    <div class="card"><div class="card-head"><h3>Traefik-routers</h3><span class="sub">${tr.routers.length} actief${bad.length ? ` · <span style="color:var(--bad)">${bad.length} met fouten</span>` : ""}</span></div>
      <div class="tablewrap"><table><thead><tr><th>Router</th><th>Regel</th><th>Status</th></tr></thead><tbody>
      ${tr.routers.map((r) => `<tr><td><code>${esc(r.name)}</code></td><td><code>${esc(r.rule)}</code></td>
        <td>${r.status === "enabled" && !r.errors.length ? '<span class="badge ok">ok</span>' : `<span class="badge bad">${esc(r.status)}</span><div class="sub">${r.errors.map(esc).join("<br>")}</div>`}</td></tr>`).join("") || `<tr><td colspan="3" class="empty">Geen gegevens</td></tr>`}
      </tbody></table></div></div>
    <div class="card"><div class="card-head"><h3>Poorten met waarschuwing</h3><span class="sub">Publiceren vraagt extra bevestiging</span></div>
      <div class="card-body">${Object.entries(st.sensitive_ports).map(([p, n]) => `<span class="badge warn" style="margin:2px">${esc(p)} · ${esc(n)}</span>`).join(" ")}</div></div>`;
  sysBind(up, bk, im);
};

/* ---- updates en back-ups ---- */
const fmtSize = (b) => (b > 1048576 ? (b / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(b / 1024)) + " kB");
const fmtEpoch = (t) => new Date(t * 1000).toLocaleString("nl-NL", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
function runBanner(st) {
  if (!st) return "";
  const what = st.action === "restore" ? "Herstellen" : "Bijwerken";
  if (st.state === "running") return `<div class="notice info"><b>${what} bezig…</b> ${esc(st.step || "")}<div class="sub">Het dashboard herstart onderweg even; deze pagina ververst vanzelf.</div></div>`;
  if (st.state === "error") return `<div class="notice bad"><b>${what} mislukt</b> bij: ${esc(st.step || "")}<br>${esc(st.message || "")}<div class="sub">Er is vooraf een back-up gemaakt (map backups/ in de installatie). Probeer opnieuw of kijk in het logboek.</div></div>`;
  if (st.state === "ok") return `<div class="notice ok"><b>${what} gelukt.</b> ${esc(st.message || "")}</div>`;
  return "";
}
function updateCard(u) {
  const running = u.status && u.status.state === "running";
  return `<div class="card"><div class="card-head"><h3>Updates</h3><button class="btn small" id="updCheck">↻ Nu controleren</button></div><div class="card-body">
    ${runBanner(u.status)}
    <div class="kv"><div>Jouw versie</div><div><b>${esc(u.current)}</b></div>
    <div>Nieuwste versie</div><div>${u.latest ? `<b>${esc(u.latest)}</b> ${u.available ? '<span class="badge warn">update beschikbaar</span>' : '<span class="badge ok">up-to-date</span>'}` : '<span class="sub">nog niet gecontroleerd</span>'}
      <div class="sub">${u.error ? esc(u.error) + " · " : ""}bron: github.com/${esc(u.repo)} (${esc(u.branch)})${u.checked ? ` · gecontroleerd ${ago(u.checked)}` : ""}</div></div></div>
    <div style="margin-top:12px;display:flex;gap:10px;align-items:center;flex-wrap:wrap">
      <button class="btn primary" id="updStart" ${u.helper && !running && u.available ? "" : "disabled"}>${u.available ? `Nu bijwerken naar ${esc(u.latest)}` : "Geen update beschikbaar"}</button>
      ${u.helper ? '<span class="sub">Maakt eerst een back-up. Het dashboard en je proxy zijn tijdens de update kort onderbroken.</span>' : '<span class="sub" style="color:var(--warn)">De update-knop is nog niet geïnstalleerd. Werk één keer bij met het commando op de Proxmox-node (zie README, hoofdstuk Bijwerken); daarna werkt deze knop.</span>'}
    </div></div></div>`;
}
function imagesCard(im, u, b) {
  const running = (u.status && u.status.state === "running") || (b.status && b.status.state === "running");
  const n = im.updates.length;
  return `<div class="card"><div class="card-head"><h3>Containers</h3><button class="btn small" id="imgCheck">↻ Nu controleren</button></div><div class="card-body">
    ${n ? `<div class="notice warn"><b>${n} container${n > 1 ? "s hebben" : " heeft"} een nieuwere versie.</b> Werk ze bij met de knop hieronder.</div>` : ""}
    ${im.error ? `<div class="sub" style="color:var(--warn)">${esc(im.error)}</div>` : ""}
    <div class="tablewrap"><table><thead><tr><th>Image</th><th>Status</th></tr></thead><tbody>
    ${im.images.map((r) => `<tr><td><code>${esc(r.image)}</code></td><td>${r.update === true ? '<span class="badge warn">nieuwere versie</span>' : r.update === false ? '<span class="badge ok">up-to-date</span>' : `<span class="sub">${esc(r.note || "–")}</span>`}</td></tr>`).join("") || `<tr><td colspan="2" class="empty">${im.checked ? "Geen images gevonden." : "Nog niet gecontroleerd."}</td></tr>`}
    </tbody></table></div>
    <div style="margin-top:12px;display:flex;gap:10px;align-items:center;flex-wrap:wrap">
      <button class="btn primary" id="imgUpdate" ${im.helper && !running && n ? "" : "disabled"}>Containers bijwerken</button>
      <span class="sub">${im.helper ? "Maakt eerst een back-up. Je proxy is tijdens het herstarten kort onderbroken." : "Hiervoor is de update-knop (helper) nodig, zie hierboven."}${im.checked ? ` · gecontroleerd ${ago(im.checked)}` : ""}</span>
    </div></div></div>`;
}
function backupCard(b, u) {
  const running = (u.status && u.status.state === "running") || (b.status && b.status.state === "running");
  const bs = b.settings;
  return `<div class="card"><div class="card-head"><h3>Back-ups</h3><div style="display:flex;gap:8px"><button class="btn small" id="bkUpload">Uploaden…</button><button class="btn small primary" id="bkCreate">+ Nu een back-up maken</button></div></div><div class="card-body">
    <input type="file" id="bkFile" accept=".tgz,.gz" class="hidden">
    <p class="sub" style="margin-top:0">Bevat je hosts, instellingen, MFA-gebruikers en -apparaten, certificaten, .env en de TransIP-key. <b>Bewaar back-ups veilig:</b> er staan geheimen in.</p>
    <label class="switch"><input type="checkbox" id="bkAuto" ${bs.enabled ? "checked" : ""}><span></span> Elke dag automatisch een back-up, bewaar de laatste
      <input type="number" id="bkKeep" min="1" max="60" value="${bs.keep}" style="width:64px;margin:0 6px"> stuks</label>
    <div class="tablewrap" style="margin-top:12px"><table><thead><tr><th>Back-up</th><th>Grootte</th><th></th></tr></thead><tbody>
    ${b.items.map((i) => `<tr><td><code>${esc(i.name)}</code><div class="sub">${fmtEpoch(i.created)}</div></td><td>${fmtSize(i.size)}</td>
      <td><div class="actions"><a class="btn small" href="/api/backups/${encodeURIComponent(i.name)}/download">Download</a>
      <button class="btn small" data-restore="${esc(i.name)}" ${u.helper && !running ? "" : "disabled"}>Herstellen</button>
      <button class="btn small danger" data-bkdel="${esc(i.name)}">✕</button></div></td></tr>`).join("") || `<tr><td colspan="3" class="empty">Nog geen back-ups.</td></tr>`}
    </tbody></table></div>
    <p class="sub">Een back-up staat op dezelfde machine als de installatie. Download er af en toe een en bewaar die elders (bijvoorbeeld op je Synology).</p></div></div>`;
}
function sysBind(up, bk, im) {
  if (!up || !bk) return;
  const running = (up.status && up.status.state === "running") || (bk.status && bk.status.state === "running");
  if (running) setTimeout(() => { if (S.view === "system") VIEWS.system().catch(() => setTimeout(() => S.view === "system" && render(), 4000)); }, 3000);
  const on = (id, fn) => { const el = $(id); if (el) el.onclick = fn; };
  on("#imgCheck", async () => { toast("Controleren…"); try { await api("/api/system/images/check", { method: "POST" }); render(); } catch (e) { toast(e.message, "bad"); } });
  on("#imgUpdate", async () => {
    if (!confirm(`${im.updates.length} container(s) bijwerken?\n\nEr wordt eerst een back-up gemaakt. Je proxy is tijdens het herstarten kort onderbroken.`)) return;
    try { await api("/api/system/containers/update", { method: "POST" }); toast("Bijwerken gestart", "ok"); render(); } catch (e) { toast(e.message, "bad"); }
  });
  on("#updCheck", async () => { try { await api("/api/system/update/check", { method: "POST" }); render(); } catch (e) { toast(e.message, "bad"); } });
  on("#updStart", async () => {
    if (!confirm(`Bijwerken naar ${up.latest}?\n\nEr wordt eerst een back-up gemaakt. Het dashboard en je proxy zijn kort onderbroken.`)) return;
    try { await api("/api/system/update/start", { method: "POST" }); toast("Update gestart", "ok"); render(); } catch (e) { toast(e.message, "bad"); }
  });
  on("#bkCreate", async () => { toast("Back-up maken…"); try { await api("/api/backups", { method: "POST" }); toast("Back-up gemaakt", "ok"); render(); } catch (e) { toast(e.message, "bad"); } });
  const save = async () => { try { await api("/api/backups/settings", { method: "PUT", body: { enabled: $("#bkAuto").checked, keep: +$("#bkKeep").value } }); toast("Opgeslagen", "ok"); } catch (e) { toast(e.message, "bad"); } };
  $("#bkAuto").onchange = save; $("#bkKeep").onchange = save;
  on("#bkUpload", () => $("#bkFile").click());
  $("#bkFile").onchange = async (e) => {
    const f = e.target.files[0]; if (!f) return;
    try {
      const r = await fetch("/api/backups/upload", { method: "POST", body: f, credentials: "same-origin" });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || "Uploaden mislukt");
      toast("Back-up geüpload", "ok"); render();
    } catch (err) { toast(err.message, "bad"); }
  };
  $$("[data-bkdel]").forEach((b) => b.onclick = async () => { if (!confirm("Deze back-up verwijderen?")) return; try { await api(`/api/backups/${encodeURIComponent(b.dataset.bkdel)}`, { method: "DELETE" }); render(); } catch (e) { toast(e.message, "bad"); } });
  $$("[data-restore]").forEach((b) => b.onclick = async () => {
    if (!confirm(`Herstellen vanuit ${b.dataset.restore}?\n\nAlle huidige instellingen, hosts en MFA-gegevens worden vervangen door die uit de back-up. Er wordt eerst een veiligheidskopie van nu gemaakt. De proxy is een minuut onderbroken.`)) return;
    try { await api(`/api/backups/${encodeURIComponent(b.dataset.restore)}/restore`, { method: "POST" }); toast("Herstellen gestart", "ok"); render(); } catch (e) { toast(e.message, "bad"); }
  });
}

/* ---- meldingen ---- */
const CH_LABEL = { email: "E-mail", ntfy: "ntfy", telegram: "Telegram", prowl: "Prowl", webhook: "Webhook" };
VIEWS.notify = async () => {
  const n = await api("/api/notify");
  actions("");
  const f = (ch, name, label, ph = "", type = "text", set = false) => `<label>${label}<input name="${ch}.${name}" type="${type}" value="${type === "password" ? "" : esc(n[ch][name] || "")}" placeholder="${set ? "(opgeslagen — leeg laten om te behouden)" : esc(ph)}" autocomplete="off"></label>`;
  const head = (ch, hint) => `<div class="card"><div class="card-head"><h3>${CH_LABEL[ch]}</h3><div style="display:flex;gap:10px;align-items:center"><button type="button" class="btn small" data-test="${ch}">Testbericht</button><label class="switch"><input type="checkbox" name="${ch}.enabled" ${n[ch].enabled ? "checked" : ""}><span></span></label></div></div><div class="card-body"><p class="sub" style="margin-top:0">${hint}</p><div class="form-grid">`;
  $("#view").innerHTML = `<form id="notifyForm">
    <div class="notice info">Een melding komt pas als een storing een paar minuten blijft duren, en niet vaker dan één keer per uur per storing. Zet minstens één kanaal aan.</div>
    ${head("email", n.smtp_ready ? "Gebruikt de SMTP-instellingen van MFA-login." : '<span style="color:var(--warn)">Vul eerst een SMTP-server in bij MFA-login → Instellingen.</span>')}${f("email", "to", "Naar e-mailadres", "jij@voorbeeld.nl")}</div></div></div>
    ${head("ntfy", "Pushmeldingen naar je telefoon via ntfy (eigen server of ntfy.sh).")}${f("ntfy", "url", "Server", "https://ntfy.sh")}${f("ntfy", "topic", "Onderwerp", "homelab-proxy-geheim")}${f("ntfy", "token", "Toegangstoken (optioneel)", "", "password", n.ntfy.token_set)}</div></div></div>
    ${head("telegram", "Maak een bot via @BotFather en haal je chat-ID op via @userinfobot.")}${f("telegram", "token", "Bot-token", "", "password", n.telegram.token_set)}${f("telegram", "chat_id", "Chat-ID", "123456789")}</div></div></div>
    ${head("prowl", "Pushmeldingen naar je iPhone via Prowl. Maak een API-key op prowlapp.com onder API Keys.")}${f("prowl", "apikey", "API-key", "", "password", n.prowl.apikey_set)}</div></div></div>
    ${head("webhook", "Stuurt een JSON-bericht (event, title, message, level) naar een URL, bijvoorbeeld Home Assistant of n8n.")}${f("webhook", "url", "URL", "https://…")}</div></div></div>
    <div class="card"><div class="card-head"><h3>Waarover melden</h3></div><div class="card-body" style="display:grid;gap:8px">
      ${Object.entries(n.event_labels).map(([k, v]) => `<label class="switch"><input type="checkbox" name="ev.${k}" ${n.events[k] ? "checked" : ""}><span></span> ${esc(v)}</label>`).join("")}
      <label style="margin-top:6px">Piek-drempel: melden bij minstens <input type="number" name="spike" min="10" value="${n.spike_threshold}" style="width:90px;margin:0 6px"> geblokkeerde verzoeken in 10 minuten</label>
    </div></div>
    <div style="margin:14px 0"><button class="btn primary">Opslaan</button> <span class="sub" id="nSaved"></span></div>
    ${n.recent.length ? `<div class="card"><div class="card-head"><h3>Laatst verstuurd</h3></div><div class="tablewrap"><table><tbody>${n.recent.map((r) => `<tr><td class="sub">${fmtEpoch(r.time)}</td><td>${esc(r.title)}</td><td class="sub">${esc((r.result || []).join(" · "))}</td></tr>`).join("")}</tbody></table></div></div>` : ""}
  </form>`;
  const form = $("#notifyForm");
  const collect = () => {
    const d = { events: {}, spike_threshold: +form.elements["spike"].value };
    Object.keys(n.event_labels).forEach((k) => d.events[k] = form.elements["ev." + k].checked);
    ["email", "ntfy", "telegram", "prowl", "webhook"].forEach((ch) => {
      d[ch] = {};
      [...form.elements].filter((e) => e.name && e.name.startsWith(ch + ".")).forEach((e) => { d[ch][e.name.split(".")[1]] = e.type === "checkbox" ? e.checked : e.value; });
    });
    return d;
  };
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await api("/api/notify", { method: "PUT", body: collect() }); toast("Opgeslagen", "ok"); render(); } catch (err) { toast(err.message, "bad"); }
  });
  $$("[data-test]").forEach((b) => b.onclick = async () => {
    try {
      await api("/api/notify", { method: "PUT", body: collect() });          // eerst opslaan, dan testen
      toast("Testbericht versturen…"); await api("/api/notify/test", { method: "POST", body: { channel: b.dataset.test } });
      toast(`✓ Testbericht verstuurd via ${CH_LABEL[b.dataset.test]}`, "ok");
    } catch (err) { toast(err.message, "bad"); }
  });
};

/* ---- logboek ---- */
VIEWS.log = async () => {
  const rows = await api("/api/log?limit=300");
  actions(`<button class="btn" onclick="render()">↻ Vernieuwen</button>`);
  const k = { error: "bad", warn: "warn", info: "info" };
  $("#view").innerHTML = `<div class="card"><div class="tablewrap"><table><thead><tr><th>Tijd</th><th>Niveau</th><th>Onderdeel</th><th>Bericht</th></tr></thead><tbody>
    ${rows.map((r) => `<tr><td class="sub" style="white-space:nowrap">${new Date(r.ts * 1000).toLocaleString("nl-NL")}</td><td><span class="badge ${k[r.level] || ""}">${esc(r.level)}</span></td><td>${esc(r.area)}</td><td>${esc(r.msg)}</td></tr>`).join("") || `<tr><td colspan="4" class="empty">Leeg</td></tr>`}
    </tbody></table></div></div>`;
};

/* ---------------- boot ---------------- */
function updateSide(o) {
  $("#sideStatus").innerHTML = `<div><span class="dot ${o.traefik_up ? "ok" : o.traefik_up === false ? "bad" : ""}"></span> Traefik ${o.traefik_up ? "actief" : o.traefik_up === false ? "offline" : "…"}</div>
    <div style="margin-top:4px">IP: ${esc(o.public_ip || "–")}</div>
    <div class="sub" style="margin-top:4px">Versie ${esc(o.version || "?")}</div>`;
}

async function boot() {
  const me = await api("/api/me");
  if (!me.user) return showLogin();
  showApp();
  const v = location.hash.slice(1);
  go(TITLES[v] ? v : "hosts");
  clearInterval(S.timer);
  S.timer = setInterval(() => {
    if (!$("#modal").classList.contains("hidden")) return;
    if (S.view === "hosts" || (S.view === "mfa" && S.mfaTab === "activity")) render();
  }, 30000);
}
boot();
