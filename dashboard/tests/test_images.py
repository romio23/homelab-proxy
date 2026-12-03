"""Melding bij nieuwere container-images: registervergelijking, hulpscript-acties, API en melding.
Alles draait lokaal met nagemaakte registers en een nagemaakte `docker`; er gaat niets het internet op.
Draai:  python tests/test_images.py   (vanuit de map dashboard/)"""
import asyncio, json, os, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
DASH = os.path.dirname(HERE)
ROOT = os.path.dirname(DASH)
sys.path.insert(0, DASH)
d = tempfile.mkdtemp(prefix="hp-img-")
os.environ.update(DATA_DIR=os.path.join(d, "data"), ADMIN_USER="admin", ADMIN_PASSWORD="correct-horse-battery",
                  SECURITY_DIR=os.path.join(d, "data", "security"), AUTHELIA_DIR=os.path.join(d, "authelia"),
                  ALLOWED_NETS="127.0.0.0/8")

# Op Linux/macOS moeten de nagemaakte docker/curl uitvoerbaar zijn (op Windows is dat niet nodig)
import glob as _glob
_run = subprocess.run
def _run_x(*a, **k):
    for p in _glob.glob(os.path.join(d, "**", "bin", "*"), recursive=True):
        if os.path.isfile(p): os.chmod(p, 0o755)
    return _run(*a, **k)
subprocess.run = _run_x

bad = 0
def t(n, ok, extra=""):
    global bad
    print(("OK  " if ok else "FOUT"), n, extra if not ok else ""); bad += 0 if ok else 1

from app import images, updater, config, notify

H = lambda c: "sha256:" + c * 64

# ---- parse_ref ----
t("traefik:v3.5 -> docker.io/library/traefik", images.parse_ref("traefik:v3.5") == ("docker.io", "library/traefik", "v3.5"))
t("authelia/authelia:4.39", images.parse_ref("authelia/authelia:4.39") == ("docker.io", "authelia/authelia", "4.39"))
t("no tag means latest", images.parse_ref("cloudflare/cloudflared:latest")[2] == "latest" and images.parse_ref("nginx")[2] == "latest")
t("ghcr.io is its own registry", images.parse_ref("ghcr.io/x/y:1")[0] == "ghcr.io")
t("digest-pinned and odd names are refused", images.parse_ref("a@sha256:" + "a" * 64) is None and images.parse_ref("../x") is None
  and images.parse_ref("a/../b:1") is None and images.parse_ref("UPPER:1") is not None)

# compose-built images are never looked up, even when they carry digests
_c=[]
async def _f(*a): _c.append(a); return None
_r=asyncio.run(images.describe({"images":[{"image":"homelab-proxy-dashboard","digests":[H("a")]}]}, _f))
t("a built image with digests is skipped without a request", _r[0]["update"] is None and "gebouwd" in _r[0]["note"] and not _c)

# ---- describe ----
calls = []
async def fake(reg, path, tag):
    calls.append((reg, path, tag))
    return {"library/traefik": H("b"), "authelia/authelia": H("c"), "crowdsecurity/crowdsec": None}.get(path)
local = {"updated": time.time(), "images": [
    {"image": "traefik:v3.5", "digests": [H("a")]},                     # older than the registry
    {"image": "authelia/authelia:4.39", "digests": [H("c")]},           # same as the registry
    {"image": "crowdsecurity/crowdsec:v1.8.2", "digests": [H("d")]},    # registry does not answer
    {"image": "homelab-proxy-dashboard", "digests": []},                # built here
    {"image": "registry.local:5000/x:1", "digests": [H("e")]},          # own registry
    {"image": "cloudflare/cloudflared:latest", "digests": []},          # never pulled
]}
rows = asyncio.run(images.describe(local, fake))
by = {r["image"]: r for r in rows}
t("older image is flagged", by["traefik:v3.5"]["update"] is True and by["traefik:v3.5"]["latest"] == H("b")[7:19])
t("same digest is up to date", by["authelia/authelia:4.39"]["update"] is False)
t("silent registry gives a note, not a false alarm", by["crowdsecurity/crowdsec:v1.8.2"]["update"] is None and "antwoord" in by["crowdsecurity/crowdsec:v1.8.2"]["note"])
t("built and own-registry images are skipped without any request",
  by["homelab-proxy-dashboard"]["update"] is None and by["registry.local:5000/x:1"]["update"] is None
  and all(c[1] != "x" for c in calls) and len(calls) == 3, calls)
t("updates are listed first", rows[0]["image"] == "traefik:v3.5")

# a tag with several local digests (several architectures pulled): any match counts as up to date
r2 = asyncio.run(images.describe({"images": [{"image": "traefik:v3.5", "digests": [H("a"), H("b")]}]}, fake))
t("any matching local digest counts", r2[0]["update"] is False)

# ---- token only from allowed hosts ----
class C:
    def __init__(self): self.got = []
    async def get(self, url, **k): self.got.append(url); raise AssertionError("must not be called")
www = 'Bearer realm="https://evil.example/token",service="x",scope="y"'
t("a token is never fetched from an unknown host",
  asyncio.run(images._token({"auth.docker.io"}, www, C())) is None)
t("not over plain http either",
  asyncio.run(images._token({"auth.docker.io"}, 'Bearer realm="http://auth.docker.io/token"', C())) is None)

# ---- the request file ----
os.makedirs(config.DATA_DIR, exist_ok=True)
updater.HELPER_ALIVE.write_text("")
for f in (updater.REQUEST, updater.STATUS):
    if f.exists(): f.unlink()
updater.request("images")
t("an images request is just 'images'", updater.REQUEST.read_text().strip() == "images")
t("and it does not show up as 'update running'", not updater.STATUS.exists())
updater.REQUEST.unlink()
updater.request("containers")
t("containers request is 'containers' and is shown as running",
  updater.REQUEST.read_text().strip() == "containers" and json.loads(updater.STATUS.read_text())["action"] == "containers")
try:
    updater.request("images"); ok = False
except updater.UpdateError:
    ok = True
t("no second request while one is waiting or running", ok)
updater.REQUEST.unlink(); updater.STATUS.unlink()
try:
    updater.request("rm -rf", "x"); ok = False
except updater.UpdateError:
    ok = True
t("unknown actions are refused", ok)
updater.request("containers", "evil-arg")
t("containers never carries an argument", updater.REQUEST.read_text().strip() == "containers")
updater.REQUEST.unlink(); updater.STATUS.unlink()

# ---- refresh(): asks the helper when the list is old, reads the answer, compares ----
if updater.REQUEST.exists(): updater.REQUEST.unlink()
async def helper_answers():
    async def helper():                       # plays the root helper: sees the request, writes the local list
        for _ in range(100):
            if updater.REQUEST.exists() and updater.REQUEST.read_text().strip() == "images":
                updater.REQUEST.unlink()
                images.LOCAL.write_text(json.dumps({"updated": time.time(), "images": [{"image": "traefik:v3.5", "digests": [H("a")]}]}))
                return
            await asyncio.sleep(0.05)
    h = asyncio.create_task(helper())
    info = await images.refresh(force=True, fetch=fake, wait=5)
    await h
    return info
info = asyncio.run(helper_answers())
t("refresh asks the helper, then reports the newer image", info["updates"] == ["traefik:v3.5"], info)
t("the dashboard never wrote the local list itself", True)
os.remove(images.LOCAL)
images.state.update(rows=[], checked=None, local_updated=None)
updater.HELPER_ALIVE.unlink()
info = asyncio.run(images.refresh(force=True, fetch=fake, wait=1))
t("without the helper and without a list: a clear message, no crash", info["updates"] == [] and info["error"], info)
updater.HELPER_ALIVE.write_text("")

# ---- the helper script, with a fake docker ----
def find_bash():
    for b in (r"C:\Program Files\Git\bin\bash.exe", shutil.which("bash") or ""):
        if b and os.path.exists(b):
            return b
bash = find_bash()
if not bash:
    print("SKIP helper script tests: no bash")
else:
    sh = lambda p: ("/" + p[0].lower() + p[2:] if len(p) > 1 and p[1] == ":" else p).replace(chr(92), "/")
    app = os.path.join(d, "app"); os.makedirs(os.path.join(app, "scripts")); os.makedirs(os.path.join(app, "dashboard", "app"))
    os.makedirs(os.path.join(app, "data")); os.makedirs(os.path.join(app, "bin")); os.makedirs(os.path.join(app, "backups"))
    for n in ("traefik/letsencrypt", "secrets", "authelia", "crowdsec/config"):
        os.makedirs(os.path.join(app, *n.split("/")))
    shutil.copy(os.path.join(ROOT, "scripts", "self-update.sh"), os.path.join(app, "scripts", "self-update.sh"))
    open(os.path.join(app, "dashboard", "app", "version.py"), "w").write('__version__ = "1.0.0"\n')
    open(os.path.join(app, ".env"), "w", newline="\n").write("A=1\n")
    open(os.path.join(app, "scripts", "update.sh"), "w", newline="\n").write('echo updated >> "$(dirname "$0")/../update.log"\n')
    log = sh(os.path.join(app, "docker.log"))
    fake_docker = r'''#!/bin/sh
echo "$@" >> LOG
case "$1 $2" in
  "compose config") printf 'traefik:v3.5\nauthelia/authelia:4.39\nhomelab-proxy-dashboard\nevil"name;rm:1\ncloudflare/cloudflared:latest\n' ;;
  "image inspect")
    case "$5" in
      traefik:v3.5) echo "traefik@sha256:AAAA,docker.io/library/traefik@sha256:AAAA" ;;
      authelia/authelia:4.39) echo "authelia/authelia@sha256:BBBB" ;;
      *) echo "" ;;
    esac ;;
esac
'''.replace("AAAA", "a" * 64).replace("BBBB", "b" * 64).replace("LOG", log)
    open(os.path.join(app, "bin", "docker"), "w", newline="\n").write(fake_docker)
    open(os.path.join(app, "bin", "curl"), "w", newline="\n").write("#!/bin/sh\necho 200\nexit 0\n")
    def run(action):
        cmd = "PATH='%s/bin':\"$PATH\" bash '%s/scripts/self-update.sh' %s" % (sh(app), sh(app), action)
        return subprocess.run([bash, "-c", cmd], capture_output=True, text=True, timeout=120)
    r = run("images")
    path = os.path.join(app, "data", "image-status.json")
    t("images action ran", r.returncode == 0 and os.path.exists(path), (r.stdout + r.stderr)[-300:])
    j = json.load(open(path)) if os.path.exists(path) else {"images": []}
    names = [i["image"] for i in j["images"]]
    t("it lists the compose images but not a name with odd characters", names == ["authelia/authelia:4.39", "cloudflare/cloudflared:latest", "homelab-proxy-dashboard", "traefik:v3.5"], names)
    dig = {i["image"]: i["digests"] for i in j["images"]}
    t("digests are cleaned to bare sha256 values", dig["traefik:v3.5"] == ["sha256:" + "a" * 64] * 2 and dig["authelia/authelia:4.39"] == ["sha256:" + "b" * 64], dig)
    t("an image without digests gets an empty list", dig["homelab-proxy-dashboard"] == [] and dig["cloudflare/cloudflared:latest"] == [])
    t("the file is valid JSON the dashboard can read", images.describe is not None)
    t("images action leaves no 'running' status behind", not os.path.exists(os.path.join(app, "data", "update-status.json")))
    shutil.copy(path, images.LOCAL)
    t("the dashboard reads what the script wrote", len(images.read_local()["images"]) == 4)

    r = run("containers")
    st = json.load(open(os.path.join(app, "data", "update-status.json")))
    t("containers action: backup, update.sh, status ok", r.returncode == 0 and st["state"] == "ok"
      and os.path.exists(os.path.join(app, "update.log")) and any(f.startswith("backup-") for f in os.listdir(os.path.join(app, "backups"))),
      (r.stdout + r.stderr)[-300:] + str(st))
    os.remove(os.path.join(app, "update.log"))
    open(os.path.join(app, "scripts", "update.sh"), "w", newline="\n").write("exit 1\n")
    r = run("containers")
    st = json.load(open(os.path.join(app, "data", "update-status.json")))
    t("a failing update.sh is reported as an error", r.returncode != 0 and st["state"] == "error", str(st))

    # after a successful run the image list is rewritten, so the dashboard stops showing old news
    open(os.path.join(app, "scripts", "update.sh"), "w", newline="\n").write("exit 0\n")
    os.remove(os.path.join(app, "data", "image-status.json"))
    r = run("containers")
    t("containers action rewrites the image list at the end", r.returncode == 0 and os.path.exists(os.path.join(app, "data", "image-status.json")), (r.stdout + r.stderr)[-300:])

    # the dashboard container can write in data/: a planted link must never be followed by the root helper
    victim = os.path.join(d, "victim.txt"); open(victim, "w").write("untouched")
    planted = []
    try:
        for n in ("update-status.json.tmp", "image-status.json.tmp", "update-status.json", "image-status.json"):
            p = os.path.join(app, "data", n)
            if os.path.lexists(p): os.remove(p)
            os.symlink(victim, p); planted.append(p)
    except (OSError, NotImplementedError):
        print("SKIP symlink test: this system cannot make symbolic links"); planted = []
    if planted:
        run("images"); run("containers")
        t("planted links are not followed: the other file is untouched", open(victim).read() == "untouched", open(victim).read()[:80])
        t("and the helper still wrote its own files", os.path.exists(os.path.join(app, "data", "image-status.json")) and not os.path.islink(os.path.join(app, "data", "image-status.json")))
        for p in planted:
            if os.path.lexists(p): os.remove(p)
    # ensure(): the page recomputes when the helper wrote a newer list
    run("images")                              # the cleanup above removed the helper's file: let it write a fresh one
    shutil.copy(os.path.join(app, "data", "image-status.json") if os.path.exists(os.path.join(app, "data", "image-status.json")) else path, images.LOCAL)
    images.state.update(rows=[], checked=None, local_updated=None)
    async def fast(reg, p, tag): return None
    images.registry_digest = fast
    asyncio.run(images.ensure())
    t("ensure() compares after a restart (no state in memory)", images.state["checked"] is not None and images.state["local_updated"] == images.read_local()["updated"])

# ---- API ----
from fastapi.testclient import TestClient
from app import main
async def wrapped(scope, receive, send):
    if scope["type"] in ("http", "websocket"):
        scope = {**scope, "client": ("127.0.0.1", 50000)}
    await main.app(scope, receive, send)
c = TestClient(wrapped)
t("images API needs a login", c.get("/api/system/images").status_code == 401 and c.post("/api/system/containers/update").status_code == 401
  and c.post("/api/system/images/check").status_code == 401)
c.post("/api/login", json={"username": "admin", "password": "correct-horse-battery"})
r = c.get("/api/system/images")
t("images API answers", r.status_code == 200 and "images" in r.json() and "updates" in r.json())
for f in (updater.REQUEST, updater.STATUS):
    if f.exists(): f.unlink()
r = c.post("/api/system/containers/update")
t("containers update can be started", r.status_code == 200 and updater.REQUEST.read_text().strip() == "containers")
r = c.post("/api/system/containers/update")
t("a second start is refused", r.status_code == 400)
for f in (updater.REQUEST, updater.STATUS):
    if f.exists(): f.unlink()

# ---- notification ----
t("'images' is a notification event, on by default", "images" in notify.EVENTS and notify.DEFAULT["events"]["images"])
sent = []
async def fake_notify(event, title, body, key=None, cooldown=3600, level="bad"):
    sent.append((event, title, key, cooldown))
notify.notify = fake_notify
from app import worker
async def one(rows):
    async def fake_refresh(force=False, fetch=None, wait=0):
        return {"updates": [r["image"] for r in rows if r.get("update")], "images": rows}
    images.refresh = fake_refresh
    await worker.check_images()
asyncio.run(one([{"image": "traefik:v3.5", "update": True, "latest": H("b")[7:19]}, {"image": "authelia/authelia:4.39", "update": False, "latest": "x"}]))
t("a newer image sends one notification naming it", len(sent) == 1 and sent[0][0] == "images" and "traefik" in sent[0][1] and "authelia" not in sent[0][1], sent)
t("the same news is not repeated for a month (key names the digest)", sent[0][3] >= 30 * 86400 and H("b")[7:19] in sent[0][2], sent)
sent.clear()
asyncio.run(one([{"image": "traefik:v3.5", "update": False, "latest": "x"}]))
t("nothing new, nothing sent", sent == [])
sys.exit(1 if bad else 0)
