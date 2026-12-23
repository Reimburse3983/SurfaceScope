import json
from contextlib import contextmanager
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

class Store:
    def __init__(self, path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS scopes(domain TEXT PRIMARY KEY, authorized_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS snapshots(
              id INTEGER PRIMARY KEY, domain TEXT NOT NULL REFERENCES scopes(domain),
              mode TEXT NOT NULL, created_at TEXT NOT NULL, data TEXT NOT NULL);
            """)
    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            with db:
                yield db
        finally:
            db.close()
    def authorize(self, domain):
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO scopes VALUES (?,?)", (domain, now()))
    def scopes(self):
        with self.connect() as db:
            return [dict(r) for r in db.execute("SELECT * FROM scopes ORDER BY domain")]
    def allowed(self, domain):
        with self.connect() as db:
            return db.execute("SELECT 1 FROM scopes WHERE domain=?", (domain,)).fetchone() is not None
    def history(self, domain, mode):
        with self.connect() as db:
            rows = db.execute("SELECT * FROM snapshots WHERE domain=? AND mode=? ORDER BY id DESC LIMIT 50",
                              (domain, mode)).fetchall()
        return [dict(id=r["id"], domain=r["domain"], mode=r["mode"], created_at=r["created_at"],
                     **json.loads(r["data"])) for r in rows]
    def save(self, domain, mode, data):
        previous = self.history(domain, mode)
        old = next((p for p in previous if p["complete"]), None)
        keys = lambda x: {(a["kind"], a["name"]) for a in x["assets"]}
        new_keys = keys(data)
        old_keys = keys(old) if old else set()
        data["changes"] = {
            "added": sorted(n for _, n in new_keys - old_keys),
            "not_observed": sorted(n for _, n in old_keys - new_keys) if data["complete"] and old else [],
            "baseline": old is None
        }
        if old is not None and "subdomains" in old and "subdomains" in data:
            before = {x["name"]: x["records"] for x in old["subdomains"] if x["complete"]}
            data["changes"]["dns_changed"] = sorted(x["name"] for x in data["subdomains"]
                if x["complete"] and x["name"] in before and x["records"] != before[x["name"]])
        stamp = now()
        with self.connect() as db:
            cur = db.execute("INSERT INTO snapshots(domain,mode,created_at,data) VALUES (?,?,?,?)",
                             (domain, mode, stamp, json.dumps(data)))
            return dict(id=cur.lastrowid, domain=domain, mode=mode, created_at=stamp, **data)

def now():
    return datetime.now(timezone.utc).isoformat()
