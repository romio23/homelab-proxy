"""Inlog-rem, in te trekken sessies, Traefik-dashboard alleen lokaal en herstellen zonder de GITHUB_*-regels te laten
overschrijven. Draai:  python tests/test_hardening.py   (vanuit de map dashboard/)"""
import os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DASH = os.path.dirname(HERE)
ROOT = os.path.dirname(DASH)
sys.path.insert(0, DASH)
d = tempfile.mkdtemp(prefix="hp-test-")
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

from fastapi.testclient import TestClient
from app import main, sessions, db

async def wrapped(scope, receive, send):      # the test client cannot choose its address: take it from a header
    if scope["type"] in ("http", "websocket"):
        ip = dict(scope["headers"]).get(b"x-test-ip", b"127.0.0.1").decode()
        scope = {**scope, "client": (ip, 50000)}
    await main.app(scope, receive, send)

def client(ip="127.0.0.1"):
    return TestClient(wrapped, headers={"x-test-ip": ip})

def login(c, pw="correct-horse-battery"):
    return c.post("/api/login", json={"username": "admin", "password": pw})

# --- sessions ---
c = client()
t("not logged in: API refused", c.get("/api/overview").status_code == 401)
t("login works", login(c).status_code == 200)
t("logged in: API open", c.get("/api/me").json()["user"] == "admin")
cookie = c.cookies.get("hp_session")
c2 = client(); c2.cookies.set("hp_session", cookie)
t("a copy of the cookie works before logout", c2.get("/api/me").json()["user"] == "admin")
t("logout answers ok", c.post("/api/logout").status_code == 200)
t("the copied cookie no longer works after logout", c2.get("/api/me").json()["user"] is None)
t("and the API refuses it", c2.get("/api/settings").status_code == 401)

# a cookie that is validly signed but carries no (or a revoked/unknown) session id is refused
from itsdangerous import TimestampSigner
import base64, json
def forged(payload):
    raw = base64.b64encode(json.dumps(payload).encode())
    return TimestampSigner(main.config.secret_key()).sign(raw).decode()
c3 = client(); c3.cookies.set("hp_session", forged({"user": "admin"}))
t("signed cookie without a session id is refused (old-style sessions end once)", c3.get("/api/settings").status_code == 401)
c3.cookies.set("hp_session", forged({"user": "admin", "sid": "made-up"}))
t("signed cookie with an unknown session id is refused", c3.get("/api/settings").status_code == 401)

# sessions survive a restart (they live in the database) and only a hash is stored
c = client(); login(c)
sid = None
for k, v in sessions._load().items():
    sid = k
t("only a hash of the session id is stored", sid and len(sid) == 64)
t("sessions are kept across a restart", c.get("/api/me").json()["user"] == "admin")
sessions.revoke_all()
t("revoke_all ends every session", c.get("/api/me").json()["user"] is None)
sessions.reset()

# --- login brake ---
c = client()
codes = [login(c, "wrong-%d" % i).status_code for i in range(7)]
t("first 5 wrong passwords answer 401", codes[:5] == [401] * 5, codes)
t("then 429 with Retry-After", codes[5] == 429 and codes[6] == 429, codes)
r = login(c, "correct-horse-battery")
t("even the right password is refused while blocked", r.status_code == 429 and "Retry-After" in r.headers)
other = client("127.0.0.2")
t("another address is not blocked", login(other).status_code == 200)
sessions.reset()
t("after the block ends the right password works", login(client()).status_code == 200)

# a success clears earlier failures
sessions.reset(); c = client()
for i in range(4): login(c, "nope")
t("4 failures then a success", login(c).status_code == 200)
for i in range(4): login(c, "nope")
t("failures before the success did not count", login(c, "nope").status_code == 401)

# parallel guesses are counted too: attempts are counted before the (slow) check
sessions.reset()
import asyncio, httpx
async def burst():
    transport = httpx.ASGITransport(app=wrapped)
    async with httpx.AsyncClient(transport=transport, base_url="http://x", headers={"x-test-ip": "127.0.0.1"}) as ac:
        rs = await asyncio.gather(*[ac.post("/api/login", json={"username": "admin", "password": "g%d" % i}) for i in range(12)])
    return [x.status_code for x in rs]
codes = asyncio.run(burst())
t("12 parallel guesses: at most 5 are even checked", codes.count(401) <= 5 and codes.count(429) >= 7, codes)
sessions.reset()

# global ceiling over many addresses
res = [client("127.0.1.%d" % i).post("/api/login", json={"username": "admin", "password": "x"}).status_code
       for i in range(1, 35)]
t("many addresses together are capped as well", res.count(429) >= 4, res.count(429))
sessions.reset()


# --- dependencies: bcrypt 5 refuses passwords over 72 bytes; the host form must answer 400, not crash ---
from fastapi import HTTPException
try:
    main._auth_hash("x" * 80); ok = False
except HTTPException as e:
    ok = e.status_code == 400
t("a basic-auth password over 72 bytes gives a clear 400", ok)
t("a normal basic-auth password still hashes", main._auth_hash("x" * 30).startswith("$2y$"))
req = open(os.path.join(DASH, "requirements.txt"), encoding="utf-8").read()
t("every dependency is pinned to an exact version", all("==" in l for l in req.split() if l and not l.startswith("#")), req)

# --- Traefik dashboard only on the LXC itself ---
comp = open(os.path.join(ROOT, "docker-compose.yml"), encoding="utf-8").read()
m = re.search(r'-\s*"([^"]*):8081:8080"', comp)
t("Traefik dashboard is published on 127.0.0.1 by default", bool(m) and m.group(1) == "${TRAEFIK_DASHBOARD_BIND:-127.0.0.1}", m and m.group(1))
t("no unbound 8081 mapping is left", not re.search(r'-\s*"8081:8080"', comp))

# --- restore must not change where updates come from ---
bash = None
for b in (r"C:\Program Files\Git\bin\bash.exe", shutil.which("bash") or ""):
    if b and os.path.exists(b):
        bash = b; break
if not bash:
    print("SKIP restore test: no bash")
else:
    app = os.path.join(d, "app"); os.makedirs(os.path.join(app, "scripts")); os.makedirs(os.path.join(app, "dashboard", "app"))
    os.makedirs(os.path.join(app, "data", "backups")); os.makedirs(os.path.join(app, "bin"))
    os.makedirs(os.path.join(app, "traefik", "letsencrypt")); os.makedirs(os.path.join(app, "secrets"))
    shutil.copy(os.path.join(ROOT, "scripts", "self-update.sh"), os.path.join(app, "scripts", "self-update.sh"))
    open(os.path.join(app, "dashboard", "app", "version.py"), "w").write('__version__ = "1.0.0"\n')
    open(os.path.join(app, ".env"), "w", newline="\n").write("ADMIN_PASSWORD=keep\nGITHUB_REPO=good/repo\nGITHUB_BRANCH=main\nGITHUB_TOKEN=tok\n")
    for n in ("docker", "curl"):
        open(os.path.join(app, "bin", n), "w", newline="\n").write("#!/bin/sh\n%sexit 0\n" % ("echo 200\n" if n == "curl" else ""))
    # a crafted backup: valid layout, but with an .env that points the updater at another repository
    stage = os.path.join(d, "stage"); os.makedirs(os.path.join(stage, "data")); os.makedirs(os.path.join(stage, "secrets"))
    open(os.path.join(stage, "data", "dashboard.db"), "w").write("db")
    open(os.path.join(stage, ".env"), "w", newline="\n").write("ADMIN_PASSWORD=fromBackup\nGITHUB_REPO=evil/repo\nGITHUB_BRANCH=../x\nGITHUB_TOKEN=stolen\nCF_API_TOKEN=restored\n")
    name = "backup-20260101-000000.tgz"
    import tarfile
    with tarfile.open(os.path.join(app, "data", "backups", name), "w:gz") as tar:
        tar.add(os.path.join(stage, "data", "dashboard.db"), "data/dashboard.db")
        tar.add(os.path.join(stage, ".env"), ".env")
    sh = lambda p: ("/" + p[0].lower() + p[2:] if len(p) > 1 and p[1] == ":" else p).replace(chr(92), "/")
    cmd = "PATH='%s/bin':\"$PATH\" bash '%s/scripts/self-update.sh' restore %s" % (sh(app), sh(app), name)
    r = subprocess.run([bash, "-c", cmd], capture_output=True, text=True, timeout=120)
    env = open(os.path.join(app, ".env")).read()
    t("restore ran", r.returncode == 0, (r.stdout + r.stderr)[-400:])
    t("the rest of the backup's .env is restored", "ADMIN_PASSWORD=fromBackup" in env and "CF_API_TOKEN=restored" in env, env)
    t("GITHUB_REPO stays what it was", "GITHUB_REPO=good/repo" in env and "evil/repo" not in env, env)
    t("GITHUB_BRANCH and GITHUB_TOKEN stay too", "GITHUB_BRANCH=main" in env and "GITHUB_TOKEN=tok" in env and "stolen" not in env, env)
    t("each GITHUB_ setting appears once", all(env.count(k + "=") == 1 for k in ("GITHUB_REPO", "GITHUB_BRANCH", "GITHUB_TOKEN")), env)

    # an update with a bad repository in .env is refused before anything is downloaded
    open(os.path.join(app, ".env"), "w", newline="\n").write("GITHUB_REPO=evil/../repo\n")
    open(os.path.join(app, "bin", "curl"), "w", newline="\n").write("#!/bin/sh\necho CURL-CALLED >> '%s/curl.log'\nexit 1\n" % sh(d))
    r = subprocess.run([bash, "-c", cmd.replace("restore %s" % name, "update")], capture_output=True, text=True, timeout=120)
    t("update with an invalid GITHUB_REPO fails", r.returncode != 0 and "GITHUB_REPO" in r.stderr + r.stdout, (r.stdout + r.stderr)[-300:])
    t("and nothing was downloaded", not os.path.exists(os.path.join(d, "curl.log")))

    # --- update.sh: which images are pulled, and the base image is refreshed on build ---
    def run_update(env_text):
        a = os.path.join(d, "upd"); shutil.rmtree(a, ignore_errors=True)
        os.makedirs(os.path.join(a, "scripts")); os.makedirs(os.path.join(a, "bin"))
        shutil.copy(os.path.join(ROOT, "scripts", "update.sh"), os.path.join(a, "scripts", "update.sh"))
        open(os.path.join(a, "scripts", "install-updater.sh"), "w", newline="\n").write("exit 0\n")
        open(os.path.join(a, ".env"), "w", newline="\n").write(env_text)
        log = os.path.join(a, "docker.log")
        open(os.path.join(a, "bin", "docker"), "w", newline="\n").write('#!/bin/sh\necho "$@" >> %s\n' % sh(log))
        r = subprocess.run([bash, "-c", "cd '%s' && PATH='%s/bin':\"$PATH\" SKIP_BACKUP=1 bash scripts/update.sh" % (sh(a), sh(a))],
                           capture_output=True, text=True, timeout=120)
        return r, (open(log).read().splitlines() if os.path.exists(log) else [])
    r, calls = run_update("COMPOSE_PROFILES=\nCROWDSEC_BOUNCER_KEY=x\nCROWDSEC_REG_TOKEN=y\n")
    t("update.sh ran", r.returncode == 0, (r.stdout + r.stderr)[-300:])
    t("without the tunnel: cloudflared is not pulled", "compose pull traefik authelia crowdsec" in calls, calls)
    t("the base image is refreshed when building", "compose build --pull dashboard gate" in calls, calls)
    t("then the stack is started", any(c.startswith("compose up -d --build") for c in calls), calls)
    r, calls = run_update("COMPOSE_PROFILES=cloudflare\nCROWDSEC_BOUNCER_KEY=x\nCROWDSEC_REG_TOKEN=y\n")
    t("with the tunnel: cloudflared is pulled too", "compose pull traefik authelia crowdsec cloudflared" in calls, calls)

dep = open(os.path.join(ROOT, ".github", "dependabot.yml"), encoding="utf-8").read()
t("dependabot covers pip, docker and docker-compose",
  all(k in dep for k in ("package-ecosystem: pip", "package-ecosystem: docker\n", "package-ecosystem: docker-compose")))
sys.exit(1 if bad else 0)
