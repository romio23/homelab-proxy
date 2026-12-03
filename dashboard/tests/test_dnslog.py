"""Dezelfde DNS-melding wordt niet elke controle opnieuw gelogd.  Draai:  python tests/test_dnslog.py  (vanuit dashboard/)"""
import os, sys, tempfile
DASH = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, DASH)
d = tempfile.mkdtemp(prefix="hp-dns-")
os.environ.update(DATA_DIR=os.path.join(d, "data"), ADMIN_USER="admin", ADMIN_PASSWORD="x", SECURITY_DIR=d, AUTHELIA_DIR=d, ALLOWED_NETS="127.0.0.0/8")
from app import worker, db
bad = 0
def t(n, ok):
    global bad; print(("OK  " if ok else "FOUT"), n); bad += 0 if ok else 1
n0 = len(db.query("SELECT 1 FROM log"))
r = [worker._log_once("warn", "overgeslagen: a.nl heeft al een CNAME") for _ in range(5)]
t("the same message is logged once", r == [True, False, False, False, False] and len(db.query("SELECT 1 FROM log")) == n0 + 1)
t("a different message is logged", worker._log_once("warn", "overgeslagen: b.nl heeft al een CNAME") is True)
t("repeat after the window", worker._log_once("error", "x", repeat_after=0) is True and worker._log_once("error", "x", repeat_after=0) is True)
sys.exit(1 if bad else 0)
