"""Disk-backed scene index for triage, literal searches and time-bounded evidence pivots."""
import json
import re
import sqlite3
from collections import Counter
from pathlib import Path

from .background import signature
from .detector import classify
from .events import normalize

WINDOW = {"guid": 21600, "instance": 21600, "session": 900, "pid": 90, "uid": 3600,
          "fuid": 3600, "transport": 45, "domain": 120}
NETWORK = ("id.orig_h", "id.resp_h", "id.resp_p", "query", "server_name", "service",
           "subject", "certificate.subject", "status_code", "action", "object", "outcome")
SECRET = re.compile(r"(?i)\b(password|passwd|api[_-]?key|authorization|token)\s*[:=]\s*(?:bearer\s+)?[^\s,;]+")
NEWLINE = re.compile(r"\s+")


def excerpt(text):
    return NEWLINE.sub(" ", SECRET.sub(r"\1=[redacted]", text)).strip()


class Evidence:
    def __init__(self, directory):
        self.db = sqlite3.connect(Path(directory) / "events.sqlite")
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA journal_mode=OFF;
            PRAGMA synchronous=OFF;
            CREATE TABLE event(ref INTEGER PRIMARY KEY, rid TEXT, source TEXT, host TEXT, ts REAL,
                               body TEXT, shape TEXT, strength INTEGER, hint TEXT, parent TEXT, child TEXT);
            CREATE TABLE link(k TEXT, ts REAL, ref INTEGER);
        """)

    def close(self):
        self.db.close()

    def ingest(self, records):
        for ref, (rid, record) in enumerate(records, 1):
            text, parent, eid, source, ts, keys, image = normalize(record)
            hits = classify(text, parent, eid, source)
            hint = " ".join(sorted(hits))
            strength = max((n for n, _ in hits.values()), default=0)
            host = next((k[1] for k in keys if k[0] == "host"), "")
            user = next((k[-1] for k in keys if k[0] == "account"), "")
            meta = " ".join(f"{k}={record[k]}" for k in NETWORK if k in record)
            # Nonstandard collectors still contribute searchable field values and rare shapes.
            if not (meta or text or eid):
                meta = json.dumps({k: v for k, v in record.items() if k != "_source_path"}, ensure_ascii=False)
            action = excerpt(" ".join(filter(None, [text[:900], meta[:350]])))
            shape = signature("|".join((source, eid, parent, action[:360])))
            identifiers = " ".join(f"{k[0]}={'/'.join(k[1:])}" for k in keys
                                   if k[0] in {"transport","uid","fuid","domain","pid"})
            child_name = re.split(r"[\\/]", image)[-1]
            parent_name = re.split(r"[\\/]", parent)[-1]
            body = excerpt(" ".join(filter(None, (eid, identifiers[:180], action, f"parent={parent}" if parent else "",
                                                  f"user={user}" if user else ""))))[:1200]
            self.db.execute("INSERT INTO event VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                            (ref, rid, source, host, ts, body, shape, strength, hint, parent_name, child_name))
            links = {json.dumps((k[0].removeprefix("parent_"), *k[1:]), separators=(",", ":"))
                     for k in keys if k[0].removeprefix("parent_") in WINDOW}
            self.db.executemany("INSERT INTO link VALUES (?,?,?)", ((k, ts, ref) for k in links))
        self.db.executescript("""
            CREATE INDEX by_link ON link(k, ts);
            CREATE INDEX by_ref ON link(ref);
            CREATE INDEX by_time ON event(host, ts);
            CREATE TABLE pattern AS SELECT shape, min(ref) AS ref, count(*) AS n, max(strength) AS strength
              FROM event GROUP BY shape;
        """)

    def shortlist(self, limit=24):
        # Reserve space for both behavior signals and rare events with no rule hit.
        # Per-source and per-tactic caps keep large homogeneous log streams from dominating.
        sql = """SELECT e.*, p.n FROM pattern p JOIN event e ON e.ref=p.ref
                 WHERE p.strength {condition} ORDER BY {order}, e.ref"""
        result = []
        seen = set()

        def add(rows, cap, why):
            lanes = Counter()
            for row in rows:
                if len(result) >= cap:
                    break
                lane = (row["source"], row["hint"])
                if row["ref"] in seen or lanes[lane] >= 3:
                    continue
                seen.add(row["ref"])
                lanes[lane] += 1
                item = self.view(row, 175)
                result.append(dict(item, frequency=row["n"], recalled_by=why))

        add(self.db.execute(sql.format(condition=">0", order="p.strength DESC, p.n")),
            limit // 2, "behavior")
        # A locally uncommon parent of an otherwise common child is an exploration
        # lead even if its executable, command and host have never been seen before.
        edges = self.db.execute("""
            WITH pairs AS (SELECT child,parent,count(*) n,min(ref) ref FROM event
                WHERE child<>'' AND parent<>'' GROUP BY child,parent),
            context AS (SELECT *,sum(n) OVER (PARTITION BY child) total FROM pairs)
            SELECT e.*,c.n FROM context c JOIN event e ON e.ref=c.ref
            WHERE c.total>=10 AND c.n*10<=c.total ORDER BY 1.0*c.n/c.total,c.ref
        """)
        add(edges, len(result) + max(1,limit//6), "unusual parent for this child")
        add(self.db.execute(sql.format(condition="=0", order="p.n, length(e.body) DESC")),
            limit, "within-scene rarity")
        return result

    @staticmethod
    def view(row, size=360):
        return dict(ref=row["ref"], host=row["host"], at=row["ts"], source=row["source"],
                    observed=row["body"][:size], hints=row["hint"])

    def read(self, ref):
        row = self.db.execute("SELECT * FROM event WHERE ref=?", (ref,)).fetchone()
        return self.view(row, 850) if row else None

    def search(self, query, skip=0, limit=6):
        words = list(dict.fromkeys(query.lower().split()))[:4]
        if not words:
            return []
        where = " AND ".join("instr(lower(host || ' ' || source || ' ' || body), ?)>0" for _ in words)
        rows = self.db.execute(f"SELECT * FROM event WHERE {where} ORDER BY strength DESC, ref LIMIT ? OFFSET ?",
                               [*words, limit, skip])
        return [self.view(row) for row in rows]

    def neighbors(self, ref, limit=9):
        root = self.db.execute("SELECT * FROM event WHERE ref=?", (ref,)).fetchone()
        if root is None:
            return []
        options = {}
        ts = root["ts"]
        for key, in self.db.execute("SELECT k FROM link WHERE ref=?", (ref,)):
            kind = json.loads(key)[0]
            if ts is None and kind not in {"guid", "uid", "fuid"}:
                continue
            sql = "SELECT ref,ts FROM link WHERE k=? AND ref<>?"
            args = [key, ref]
            if ts is not None:
                sql += " AND ts BETWEEN ? AND ?"
                args += [ts - WINDOW[kind], ts + WINDOW[kind]]
            rows = self.db.execute(sql + " LIMIT 33", args).fetchall()
            if len(rows) > 32:
                continue
            weight = 2 if kind in {"guid", "uid", "fuid", "instance", "transport"} else 1
            for other, when in rows:
                distance = abs(when-ts) if when is not None and ts is not None else 0
                rank = (-weight, distance, kind)
                options[other] = min(options.get(other, rank), rank)
        if ts is not None and root["host"]:
            rows = self.db.execute("""SELECT ref,abs(ts-?) AS distance FROM event WHERE host=?
                AND ts BETWEEN ? AND ? AND ref<>? ORDER BY distance,ref LIMIT 6""",
                                   (ts, root["host"], ts-60, ts+60, ref))
            for other, distance in rows:
                options.setdefault(other, (0, distance, "host/time only"))
        result = []
        for other in sorted(options, key=lambda r: (options[r], r))[:limit]:
            row = self.db.execute("SELECT * FROM event WHERE ref=?", (other,)).fetchone()
            result.append(dict(self.view(row), via=options[other][2]))
        return result

    def physical_id(self, ref):
        return self.db.execute("SELECT rid FROM event WHERE ref=?", (ref,)).fetchone()[0]
