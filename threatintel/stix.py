"""Sharing what ThreatIntel knows: a STIX 2.1 bundle (indicators with patterns, and the relationships between
them) that other tools can read, and a plain CSV."""
from __future__ import annotations

import csv
import io
import json
import uuid

from .intel import Intel, band
from .store import Store

NAMESPACE = uuid.UUID("6f1d0e2a-5c1b-4d8e-9f3a-2b7c4e6a8d10")  # the same indicator always gets the same STIX id
PATTERN = {"ip": "{v}-addr:value", "cidr": "{v}-addr:value", "domain": "domain-name:value", "url": "url:value", "email": "email-addr:value",
           "md5": "file:hashes.MD5", "sha1": "file:hashes.'SHA-1'", "sha256": "file:hashes.'SHA-256'"}


def stix_id(kind: str, value: str) -> str:
    return f"indicator--{uuid.uuid5(NAMESPACE, f'{kind}:{value}')}"


def pattern(kind: str, value: str) -> str:
    target = PATTERN[kind].format(v="ipv6" if ":" in value else "ipv4")
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"[{target} = '{escaped}']"


def _ts(s: str) -> str:
    return s.replace("+00:00", "Z") if s.endswith("+00:00") else s


def bundle(intel: Intel, min_score: int = 1, include_expired: bool = False) -> dict:
    statuses = ("active", "expired") if include_expired else ("active",)
    rows = [Store.row(r) for r in intel.s.q("SELECT * FROM indicators WHERE score >= ? ORDER BY id", min_score) if r["status"] in statuses]
    objects, ids = [], {}
    for r in rows:
        sid = stix_id(r["kind"], r["value"])
        ids[r["id"]] = sid
        objects.append({"type": "indicator", "spec_version": "2.1", "id": sid, "created": _ts(r["first_seen"]), "modified": _ts(r["last_seen"]),
                        "name": f"{r['kind']} {r['value']}", "indicator_types": ["malicious-activity"], "pattern": pattern(r["kind"], r["value"]),
                        "pattern_type": "stix", "valid_from": _ts(r["first_seen"]), "confidence": r["score"],
                        "labels": r["tags"] + [f"confidence-{band(r['score'])}"]})
    for rel in intel.s.q("SELECT * FROM relations ORDER BY at"):
        if rel["a"] in ids and rel["b"] in ids:
            key = f"{ids[rel['a']]}:{ids[rel['b']]}:{rel['kind']}"
            rid = f"relationship--{uuid.uuid5(NAMESPACE, key)}"
            objects.append({"type": "relationship", "spec_version": "2.1", "id": rid, "created": _ts(rel["at"]), "modified": _ts(rel["at"]),
                            "relationship_type": rel["kind"], "source_ref": ids[rel["a"]], "target_ref": ids[rel["b"]]})
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


def to_csv(intel: Intel, min_score: int = 1) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["kind", "value", "score", "confidence", "status", "first_seen", "last_seen", "sightings", "tags"])
    for r in intel.s.q("SELECT * FROM indicators WHERE score >= ? ORDER BY score DESC", min_score):
        value = r["value"]
        if value[:1] in "=+-@\t\r":  # never a formula when opened in a spreadsheet
            value = "'" + value
        w.writerow([r["kind"], value, r["score"], band(r["score"]), r["status"], r["first_seen"], r["last_seen"], r["sightings"], ";".join(json.loads(r["tags"]))])
    return buf.getvalue()
