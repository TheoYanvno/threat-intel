"""ThreatIntel's brain: adding sightings, scoring how sure we are, relating indicators, checking values against
what's known, and ingesting reports and feeds.

How the score works (0-100): each sighting counts for its confidence x its source's reliability, halved every
half-life (an IP address goes stale in about two weeks, a file hash stays bad for a year). Only the strongest
sighting from each source counts, so one feed repeating itself every day doesn't make an indicator look surer,
while independent sources do: the score is 1 - (1 - a)(1 - b)... over the sources.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

from . import indicators as ind
from .store import Store, iso, parse_time

HALF_LIFE_DAYS = {"ip": 14, "cidr": 30, "url": 30, "domain": 60, "email": 90, "md5": 365, "sha1": 365, "sha256": 365}
DEFAULT_RELIABILITY = 60
EXPIRE_BELOW = 5
CO_OCCUR_MAX = 25  # indicators in one report related to each other only when the report is this small


def band(score: int) -> str:
    return "high" if score >= 70 else "medium" if score >= 40 else "low" if score > 0 else "none"


VERDICT = {"high": "known bad", "medium": "suspicious", "low": "weak signal", "none": "unknown"}


class Intel:
    def __init__(self, store: Store, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.s, self.clock = store, clock

    # ---------- sources and the allowlist ----------
    def set_source(self, name: str, reliability: int, note: str = "") -> None:
        if not 0 <= reliability <= 100:
            raise ValueError("reliability is 0-100")
        self.s.run("INSERT OR REPLACE INTO sources (name, reliability, note) VALUES (?, ?, ?)", name, reliability, note)
        for r in self.s.q("SELECT DISTINCT indicator_id FROM sightings WHERE source = ?", name):
            self.rescore(r["indicator_id"])

    def reliability(self, source: str) -> int:
        r = self.s.one("SELECT reliability FROM sources WHERE name = ?", source)
        return r["reliability"] if r else DEFAULT_RELIABILITY

    def allow(self, value: str, kind: str | None = None, note: str = "") -> tuple[str, str]:
        kind, value = ind.normalize(value, kind)
        self.s.run("INSERT OR REPLACE INTO allowlist (kind, value, note, at) VALUES (?, ?, ?, ?)", kind, value, note, iso(self.clock()))
        for r in self.s.q("SELECT id, kind, value FROM indicators WHERE status != 'allowlisted'"):
            if self.allowed(r["kind"], r["value"]):
                self.s.run("UPDATE indicators SET status = 'allowlisted', score = 0 WHERE id = ?", r["id"])
        return kind, value

    def allowed(self, kind: str, value: str) -> str | None:
        """Why this value must never be treated as a threat, or None."""
        if kind == "ip" and ind.is_safe_ip(value):
            return "a private or local address"
        if self.s.one("SELECT 1 FROM allowlist WHERE kind = ? AND value = ?", kind, value):
            return "on the allowlist"
        if kind == "ip":
            ip = ipaddress.ip_address(value)
            for r in self.s.q("SELECT value FROM allowlist WHERE kind = 'cidr'"):
                net = ipaddress.ip_network(r["value"])
                if net.version == ip.version and ip in net:
                    return f"inside allowlisted {r['value']}"
        if kind in ("domain", "email", "url"):
            host_kind, host = ("domain", value.split("@")[-1]) if kind == "email" else ind.url_host(value) if kind == "url" else ("domain", value)
            if kind != "domain" and (why := self.allowed(host_kind, host)):
                return why
            for d in ind.parent_domains(host) if host_kind == "domain" else []:
                if self.s.one("SELECT 1 FROM allowlist WHERE kind = 'domain' AND value = ?", d):
                    return f"under allowlisted {d}"
        return None

    # ---------- adding ----------
    def add(self, value: str, kind: str | None = None, source: str = "manual", confidence: int = 70, at: str | None = None,
            asset: str | None = None, report: str | None = None, note: str | None = None, tags: Iterable[str] = ()) -> dict:
        """Record one sighting. Returns {"id", "kind", "value", "new"} or {"skipped": reason}."""
        kind, value = ind.normalize(value, kind)
        if why := self.allowed(kind, value):
            return {"kind": kind, "value": value, "skipped": why}
        confidence = max(0, min(100, int(confidence)))
        at = iso(parse_time(at)) if at else iso(self.clock())
        row = self.s.one("SELECT * FROM indicators WHERE kind = ? AND value = ?", kind, value)
        if row is None:
            iid = self.s.run("INSERT INTO indicators (kind, value, first_seen, last_seen, tags, context) VALUES (?, ?, ?, ?, ?, ?)",
                             kind, value, at, at, json.dumps(sorted(set(tags))), json.dumps(ind.context(kind, value)))
            new = True
        else:
            iid, new = row["id"], False
            merged = sorted(set(json.loads(row["tags"])) | set(tags))
            self.s.run("""UPDATE indicators SET first_seen = MIN(first_seen, ?), last_seen = MAX(last_seen, ?), tags = ?,
                          status = CASE WHEN status = 'expired' THEN 'active' ELSE status END WHERE id = ?""", at, at, json.dumps(merged), iid)
        self.s.run("INSERT INTO sightings (indicator_id, at, source, confidence, asset, report, note) VALUES (?, ?, ?, ?, ?, ?, ?)",
                   iid, at, source, confidence, asset, report, note)
        self.s.run("UPDATE indicators SET sightings = (SELECT COUNT(*) FROM sightings WHERE indicator_id = ?) WHERE id = ?", iid, iid)
        # What an address or a mail address is made of is a relation too.
        if kind in ("url", "email"):
            hk, hv = ind.url_host(value) if kind == "url" else ("domain", value.split("@")[1])
            if not self.allowed(hk, hv):
                host = self.s.one("SELECT id FROM indicators WHERE kind = ? AND value = ?", hk, hv)
                hid = host["id"] if host else self.s.run("INSERT INTO indicators (kind, value, first_seen, last_seen, context) VALUES (?, ?, ?, ?, ?)",
                                                         hk, hv, at, at, json.dumps(ind.context(hk, hv)))
                self.relate(iid, hid, "hosted-on" if kind == "url" else "uses-domain", source)
        self.rescore(iid)
        return {"id": iid, "kind": kind, "value": value, "new": new}

    def relate(self, a: int, b: int, kind: str = "related-to", source: str = "manual") -> None:
        if a == b:
            return
        self.s.run("INSERT OR IGNORE INTO relations (a, b, kind, source, at) VALUES (?, ?, ?, ?, ?)", a, b, kind, source, iso(self.clock()))

    # ---------- scoring ----------
    def score(self, iid: int) -> int:
        row = self.s.one("SELECT kind, status FROM indicators WHERE id = ?", iid)
        if not row or row["status"] in ("allowlisted", "false-positive"):
            return 0
        now, half = self.clock(), HALF_LIFE_DAYS[row["kind"]]
        best: dict[str, float] = {}
        for s in self.s.q("SELECT source, confidence, at FROM sightings WHERE indicator_id = ?", iid):
            age = max(0.0, (now - parse_time(s["at"])).total_seconds() / 86400)
            c = s["confidence"] / 100 * self.reliability(s["source"]) / 100 * 0.5 ** (age / half)
            best[s["source"]] = max(best.get(s["source"], 0.0), c)
        miss = 1.0
        for c in best.values():
            miss *= 1 - c
        return round((1 - miss) * 100)

    def rescore(self, iid: int | None = None) -> None:
        ids = [iid] if iid is not None else [r["id"] for r in self.s.q("SELECT id FROM indicators")]
        for i in ids:
            self.s.run("UPDATE indicators SET score = ? WHERE id = ?", self.score(i), i)

    def expire(self, below: int = EXPIRE_BELOW) -> int:
        """Rescore everything; active indicators that have faded below `below` become expired (kept, with their history)."""
        self.rescore()
        before = self.s.one("SELECT COUNT(*) AS n FROM indicators WHERE status = 'expired'")["n"]
        self.s.run("UPDATE indicators SET status = 'expired' WHERE status = 'active' AND score < ? AND sightings > 0", below)
        return self.s.one("SELECT COUNT(*) AS n FROM indicators WHERE status = 'expired'")["n"] - before

    def mark(self, iid: int, status: str, note: str = "") -> None:
        if status not in ("active", "false-positive"):
            raise ValueError("status is active or false-positive")
        self.s.run("UPDATE indicators SET status = ?, note = ? WHERE id = ?", status, note or None, iid)
        self.rescore(iid)

    # ---------- checking ----------
    def check(self, value: str, kind: str | None = None, record: bool = True) -> dict:
        """Is this value known? Looks at the value itself, and for an address also the networks it's in; for a
        domain its parent domains; for a web or mail address its host."""
        try:
            kind, value = ind.normalize(value, kind)
        except ValueError as e:
            return {"value": value, "verdict": "invalid", "score": 0, "reasons": [str(e)]}
        out = {"kind": kind, "value": value, "defanged": ind.defang(kind, value), "indicator": None, "score": 0, "reasons": [], "matches": []}
        if why := self.allowed(kind, value):
            out.update(verdict="allowlisted", reasons=[f"Never flagged: {why}."])
            return out
        candidates = [(kind, value, "itself")]
        if kind == "ip":
            ip = ipaddress.ip_address(value)
            for r in self.s.q("SELECT value FROM indicators WHERE kind = 'cidr' AND status = 'active'"):
                net = ipaddress.ip_network(r["value"])
                if net.version == ip.version and ip in net:
                    candidates.append(("cidr", r["value"], f"inside {r['value']}"))
        host_kind, host = (ind.url_host(value) if kind == "url" else ("domain", value.split("@")[1]) if kind == "email" else (kind, value))
        if kind in ("url", "email"):
            candidates.append((host_kind, host, f"its host {host}"))
        if host_kind == "domain":
            candidates += [("domain", d, f"under {d}") for d in ind.parent_domains(host)]
        best = 0
        for k, v, how in candidates:
            r = self.s.one("SELECT * FROM indicators WHERE kind = ? AND value = ? AND status IN ('active', 'expired')", k, v)
            if not r:
                continue
            sc = self.score(r["id"])
            out["matches"].append({"id": r["id"], "kind": k, "value": v, "how": how, "score": sc, "status": r["status"], "lastSeen": r["last_seen"]})
            if how == "itself":
                out["indicator"] = r["id"]
            # A parent domain or a network counts a little less than the exact value.
            best = max(best, sc if how == "itself" else round(sc * 0.8))
            srcs = sorted({s["source"] for s in self.s.q("SELECT source FROM sightings WHERE indicator_id = ?", r["id"])})
            out["reasons"].append(f"Matches {k} {v} ({how}): score {sc}, {r['sightings']} sighting(s) from {', '.join(srcs) or 'relations only'}, last seen {r['last_seen'][:10]}"
                                  + (" (expired)" if r["status"] == "expired" else ""))
        out["score"] = best
        out["verdict"] = VERDICT[band(best)]
        if not out["matches"] and (signs := ind.context(kind, value).get("signs")):
            out["reasons"] += [f"Not known, but: {s}." for s in signs]
        if record:
            self.s.run("INSERT INTO checks (at, kind, value, verdict, score) VALUES (?, ?, ?, ?, ?)", iso(self.clock()), kind, value, out["verdict"], best)
        return out

    # ---------- reading ----------
    def get(self, iid: int) -> dict | None:
        r = Store.row(self.s.one("SELECT * FROM indicators WHERE id = ?", iid))
        if not r:
            return None
        r["score"] = self.score(iid)
        r["band"] = band(r["score"])
        r["defanged"] = ind.defang(r["kind"], r["value"])
        r["sightingsList"] = self.s.q("SELECT at, source, confidence, asset, report, note FROM sightings WHERE indicator_id = ? ORDER BY at DESC", iid)
        r["related"] = self.s.q("""SELECT i.id, i.kind, i.value, i.score, r.kind AS relation, 'out' AS direction FROM relations r JOIN indicators i ON i.id = r.b WHERE r.a = ?
                                   UNION ALL SELECT i.id, i.kind, i.value, i.score, r.kind, 'in' FROM relations r JOIN indicators i ON i.id = r.a WHERE r.b = ?
                                   ORDER BY 4 DESC""", iid, iid)
        r["assets"] = sorted({s["asset"] for s in r["sightingsList"] if s["asset"]})
        return r

    def search(self, text: str = "", kind: str = "", band_: str = "", status: str = "", limit: int = 200) -> list[dict]:
        sql, args = "SELECT * FROM indicators WHERE 1 = 1", []
        if text:
            sql += " AND (value LIKE ? OR tags LIKE ?)"
            args += [f"%{ind.refang(text).lower()}%"] * 2
        if kind:
            sql += " AND kind = ?"
            args.append(kind)
        if status:
            sql += " AND status = ?"
            args.append(status)
        lo, hi = {"high": (70, 101), "medium": (40, 70), "low": (1, 40), "none": (0, 1)}.get(band_, (0, 101))
        sql += " AND score >= ? AND score < ? ORDER BY score DESC, last_seen DESC LIMIT ?"
        args += [lo, hi, limit]
        return [dict(Store.row(r), band=band(r["score"])) for r in self.s.q(sql, *args)]

    def status(self) -> dict:
        rows = self.s.q("SELECT kind, status, score FROM indicators")
        return {
            "total": len(rows),
            "byKind": {k: sum(1 for r in rows if r["kind"] == k) for k in ind.KINDS if any(r["kind"] == k for r in rows)},
            "byBand": {b: sum(1 for r in rows if r["status"] == "active" and band(r["score"]) == b) for b in ("high", "medium", "low")},
            "expired": sum(1 for r in rows if r["status"] == "expired"),
            "allowlisted": len(self.s.q("SELECT 1 FROM allowlist")),
            "sources": self.s.q("""SELECT s.source AS name, COUNT(*) AS sightings, MAX(s.at) AS last, COALESCE(src.reliability, ?) AS reliability
                                   FROM sightings s LEFT JOIN sources src ON src.name = s.source GROUP BY s.source ORDER BY last DESC""", DEFAULT_RELIABILITY),
            "recent": self.s.q("""SELECT s.at, s.source, s.asset, i.id, i.kind, i.value, i.score FROM sightings s JOIN indicators i ON i.id = s.indicator_id
                                  ORDER BY s.at DESC, s.id DESC LIMIT 25"""),
            "checks": self.s.q("SELECT at, kind, value, verdict, score FROM checks ORDER BY id DESC LIMIT 15"),
        }

    # ---------- ingesting ----------
    def ingest(self, items: Iterable[dict], source: str, confidence: int = 70, report: str | None = None) -> dict:
        """items: dicts with value and optionally kind, confidence, at, asset, note, tags. Indicators from one
        small report are related to each other ("seen-with")."""
        added, skipped, invalid, ids = 0, [], [], []
        for it in items:
            try:
                res = self.add(it["value"], it.get("kind") or None, source=it.get("source") or source, confidence=int(it.get("confidence") or confidence),
                               at=it.get("at") or None, asset=it.get("asset") or None, report=report, note=it.get("note") or None, tags=it.get("tags") or ())
            except (ValueError, KeyError) as e:
                invalid.append({"value": str(it.get("value", ""))[:200], "why": str(e)})
                continue
            if "skipped" in res:
                skipped.append({"value": res["value"], "why": res["skipped"]})
            else:
                added += 1
                if res["id"] not in ids:
                    ids.append(res["id"])
        if report and 2 <= len(ids) <= CO_OCCUR_MAX:
            for i, a in enumerate(ids):
                for b in ids[i + 1:]:
                    self.relate(a, b, "seen-with", source)
        return {"added": added, "indicators": len(ids), "skipped": skipped, "invalid": invalid}

    def ingest_text(self, text: str, source: str, confidence: int = 60, report: str | None = None) -> dict:
        return self.ingest([{"kind": k, "value": v} for k, v in ind.extract(text)], source, confidence, report)

    def ingest_file(self, path: str | Path, source: str | None = None, confidence: int = 70) -> dict:
        p = Path(path)
        text = p.read_text(encoding="utf-8-sig", errors="replace")
        source = source or p.stem
        if p.suffix.lower() == ".csv":
            return self.ingest(parse_csv(text), source, confidence, report=p.name)
        if p.suffix.lower() == ".json":
            data = json.loads(text)
            if isinstance(data, dict) and data.get("type") == "bundle":
                return self.ingest_stix(data, source, confidence)
            items = [{"value": x} if isinstance(x, str) else x for x in (data if isinstance(data, list) else data.get("indicators", []))]
            return self.ingest(items, source, confidence, report=p.name)
        return self.ingest_text(text, source, min(confidence, 60), report=p.name)

    def ingest_stix(self, bundle: dict, source: str, confidence: int = 70) -> dict:
        """Indicators with simple equality patterns from a STIX 2.1 bundle, and the relationships between them."""
        items, by_stix = [], {}
        for o in bundle.get("objects", []):
            if o.get("type") != "indicator" or o.get("pattern_type", "stix") != "stix":
                continue
            for obj, prop, val in STIX_TERM.findall(o.get("pattern", "")):
                kind = STIX_KINDS.get((obj, prop.split(".")[0] if prop.startswith("value") else prop.lower().replace("'", "")))
                if kind:
                    val = val.replace("\\'", "'").replace("\\\\", "\\")
                    if kind == "ip" and "/" in val:
                        kind = "cidr"
                    items.append({"value": val, "kind": kind, "confidence": o.get("confidence", confidence), "at": o.get("valid_from"),
                                  "note": o.get("name"), "_stix": o.get("id")})
        res = self.ingest(items, source, confidence)
        for it in items:
            try:
                k, v = ind.normalize(it["value"], it["kind"])
            except ValueError:
                continue
            r = self.s.one("SELECT id FROM indicators WHERE kind = ? AND value = ?", k, v)
            if r:
                by_stix[it["_stix"]] = r["id"]
        for o in bundle.get("objects", []):
            if o.get("type") == "relationship" and o.get("source_ref") in by_stix and o.get("target_ref") in by_stix:
                self.relate(by_stix[o["source_ref"]], by_stix[o["target_ref"]], o.get("relationship_type", "related-to"), source)
        return res


STIX_TERM = re.compile(r"\[\s*([a-z0-9-]+):(value|hashes\.(?:'[^']+'|[A-Za-z0-9-]+))\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]")
STIX_KINDS = {("ipv4-addr", "value"): "ip", ("ipv6-addr", "value"): "ip", ("domain-name", "value"): "domain", ("url", "value"): "url",
              ("email-addr", "value"): "email", ("file", "hashes.md5"): "md5", ("file", "hashes.sha-1"): "sha1", ("file", "hashes.sha1"): "sha1",
              ("file", "hashes.sha-256"): "sha256", ("file", "hashes.sha256"): "sha256"}

CSV_COLUMNS = {"value": ("value", "indicator", "ioc", "observable"), "kind": ("kind", "type", "indicator_type"), "confidence": ("confidence", "score"),
               "at": ("at", "first_seen", "date", "seen", "timestamp"), "source": ("source", "feed"), "asset": ("asset", "host"), "note": ("note", "description", "comment"),
               "tags": ("tags", "tag", "labels")}


def parse_csv(text: str) -> list[dict]:
    rows = list(csv.DictReader(io.StringIO(text)))
    if not rows:
        return []
    heads = {h.lower().strip(): h for h in rows[0].keys() if h}
    pick = {k: next((heads[n] for n in names if n in heads), None) for k, names in CSV_COLUMNS.items()}
    if not pick["value"]:
        raise ValueError("the CSV needs a value (or indicator/ioc) column")
    out = []
    for r in rows:
        it = {k: (r.get(col) or "").strip() for k, col in pick.items() if col}
        if it.get("tags"):
            it["tags"] = [t.strip() for t in re.split(r"[;|,]", it["tags"]) if t.strip()]
        if it.get("value"):
            out.append(it)
    return out
