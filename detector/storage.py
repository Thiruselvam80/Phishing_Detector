"""Single workstation store. Keep reports separate from raw mailbox data."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, directory, dsn=None):
        self.db = directory / "reports.sqlite"
        self.dsn = dsn
        identity = "BIGSERIAL PRIMARY KEY" if dsn else "INTEGER PRIMARY KEY AUTOINCREMENT"
        with self.connect() as db:
            db.execute(f"""CREATE TABLE IF NOT EXISTS reports (
                id {identity}, created TEXT NOT NULL, source TEXT NOT NULL,
                kind TEXT NOT NULL, score INTEGER NOT NULL, report TEXT NOT NULL,
                review TEXT NOT NULL DEFAULT 'Open', event TEXT UNIQUE)""")
            db.execute("CREATE TABLE IF NOT EXISTS checkpoints (name TEXT PRIMARY KEY, value TEXT NOT NULL)")

    @contextmanager
    def connect(self):
        if self.dsn:
            import psycopg
            conn = psycopg.connect(self.dsn, connect_timeout=8)
        else:
            conn = sqlite3.connect(self.db, timeout=10)
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def sql(self, db, query, *values):
        return db.execute(query.replace("?", "%s") if self.dsn else query, values)

    def read(self, name):
        with self.connect() as db:
            row = self.sql(db, "SELECT value FROM checkpoints WHERE name=?", name).fetchone()
            return json.loads(row[0]) if row else None

    def write(self, name, value):
        with self.connect() as db:
            self.sql(db, """INSERT INTO checkpoints(name,value) VALUES (?,?)
                ON CONFLICT(name) DO UPDATE SET value=excluded.value""", name, json.dumps(value))

    def seen(self, event):
        with self.connect() as db:
            return bool(self.sql(db, "SELECT id FROM reports WHERE event=?", event).fetchone())

    def add(self, report, source, event=None):
        with self.connect() as db:
            row = self.sql(db, """INSERT INTO reports(created,source,kind,score,report,event)
                VALUES (?,?,?,?,?,?) ON CONFLICT(event) DO NOTHING RETURNING id""",
                now(), source, report["type"], report["score"], json.dumps(report), event).fetchone()
            return row[0] if row else None

    def get(self, ident):
        with self.connect() as db:
            row = self.sql(db, "SELECT created,source,report,review FROM reports WHERE id=?", ident).fetchone()
            if row:
                return dict(json.loads(row[2]), id=ident, created=row[0], source=row[1], review=row[3])

    def review(self, ident, status):
        if status not in ("Open", "Investigating", "Confirmed", "False positive", "Resolved"):
            raise ValueError("Choose a review status.")
        with self.connect() as db:
            self.sql(db, "UPDATE reports SET review=? WHERE id=?", status, ident)

    def recent(self, before=0, view="all", count=50):
        filters = {"all": "", "alerts": " AND score>=60 AND review IN ('Open','Investigating')",
                   "email": " AND kind='email'", "url": " AND kind='url'",
                   "auto": " AND source NOT IN ('Manual','Upload')",
                   "false": " AND review='False positive'"}
        with self.connect() as db:
            rows = self.sql(db, """SELECT id,created,source,report,review FROM reports
                WHERE id < ?""" + filters.get(view, "") + " ORDER BY id DESC LIMIT ?",
                before or 2**63-1, count).fetchall()
        return [dict(id=i, created=c, source=s, review=r, **{k: data[k] for k in
                ("type", "title", "score", "risk", "sender", "incomplete") if k in data})
                for i, c, s, raw, r in rows for data in [json.loads(raw)]]

    def stats(self):
        with self.connect() as db:
            total, mail, high, alerts, auto = db.execute("""SELECT COUNT(*),
              COUNT(CASE WHEN kind='email' THEN 1 END),
              COUNT(CASE WHEN score>=60 THEN 1 END),
              COUNT(CASE WHEN score>=60 AND review IN ('Open','Investigating') THEN 1 END),
              COUNT(CASE WHEN source NOT IN ('Manual','Upload') THEN 1 END) FROM reports""").fetchone()
            today = datetime.now(timezone.utc).date()
            trend = {(today-timedelta(days=i)).isoformat(): [0, 0] for i in range(6, -1, -1)}
            for day, n, h in self.sql(db, """SELECT substr(created,1,10),COUNT(*),
                COUNT(CASE WHEN score>=60 THEN 1 END)
                FROM reports WHERE created>=? GROUP BY substr(created,1,10)""", next(iter(trend))):
                trend[day] = [n, h]
        return dict(total=total, email=mail, url=total-mail, high=high, alerts=alerts,
                    automatic=auto, trend=trend)
