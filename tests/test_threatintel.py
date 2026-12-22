"""ThreatIntel: normalizing and extracting indicators, scoring with decay and independent sources, the allowlist,
checking, relations, ingesting feeds and reports, and STIX round trips."""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from threatintel import indicators as ind  # noqa: E402
from threatintel import stix  # noqa: E402
from threatintel.__main__ import main  # noqa: E402
from threatintel.intel import Intel, parse_csv  # noqa: E402
from threatintel.store import Store  # noqa: E402

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
HASH = "d2f7e1c5a9b8f0e3c4d1a6b7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7"


class IndicatorTest(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(ind.normalize("HXXPS://Evil[.]Example:443/a?b=1#frag"), ("url", "https://evil.example/a?b=1"))
        self.assertEqual(ind.normalize("http://Evil.Example"), ("url", "http://evil.example/"))
        self.assertEqual(ind.normalize("::ffff:203.0.113.9"), ("ip", "203.0.113.9"))
        self.assertEqual(ind.normalize("2001:DB8:0:0::1"), ("ip", "2001:db8::1"))
        self.assertEqual(ind.normalize("203.0.113.77/24"), ("cidr", "203.0.113.0/24"))
        self.assertEqual(ind.normalize("203.0.113.7/32"), ("ip", "203.0.113.7"))
        self.assertEqual(ind.normalize("Evil.Example."), ("domain", "evil.example"))
        self.assertEqual(ind.normalize("bücher.example"), ("domain", "xn--bcher-kva.example"))
        self.assertEqual(ind.normalize("Bad.Guy[@]Evil[.]Example"), ("email", "Bad.Guy@evil.example"))
        self.assertEqual(ind.normalize(HASH.upper()), ("sha256", HASH))
        self.assertEqual(ind.normalize("d41d8cd98f00b204e9800998ecf8427e")[0], "md5")

    def test_invalid_values_are_refused(self):
        for bad, kind in (("not-a-domain", None), ("javascript:alert(1)", "url"), ("999.1.1.1", "ip"), ("abc", "sha256"), ("-bad-.example", "domain"), ("", None)):
            with self.assertRaises(ValueError, msg=bad):
                ind.normalize(bad, kind)

    def test_extract_from_a_report(self):
        found = ind.extract((ROOT / "examples" / "report.txt").read_text(encoding="utf-8"))
        self.assertIn(("email", "billing@invoice-portal-7731.example"), found)
        self.assertIn(("url", "https://invoice-portal-7731.example/view/INV-2231.html"), found)
        self.assertIn(("sha256", HASH), found)
        self.assertIn(("ip", "198.51.100.23"), found)
        self.assertIn(("domain", "cdn-sync-update.example"), found)
        self.assertIn(("ip", "10.0.0.5"), found)  # extracted; the allowlist decides later
        values = [v for _, v in found]
        self.assertNotIn("INV-2231.pdf.exe", values)  # a file name, not a domain
        self.assertNotIn("invoice-portal-7731.example", values)  # already inside the address and the email
        self.assertEqual(len(found), len(set(found)))

    def test_defang_and_context(self):
        self.assertEqual(ind.defang("url", "https://evil.example/x"), "hxxps://evil[.]example/x")
        self.assertEqual(ind.normalize(ind.defang("url", "https://evil.example/x")), ("url", "https://evil.example/x"))
        signs = ind.context("url", "https://paypa1-secure-login-verify.example/account/login.php")["signs"]
        self.assertTrue(any("hyphens" in s for s in signs) and any("sign-in" in s for s in signs))
        self.assertEqual(ind.context("ip", "10.1.2.3")["scope"], "private or local")


class IntelTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "ti.db")
        self.store = Store(self.db)
        self.now = NOW
        self.intel = Intel(self.store, clock=lambda: self.now)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_one_source_repeating_itself_does_not_raise_the_score(self):
        a = self.intel.add("203.0.113.45", source="feed-a", confidence=80)
        first = self.intel.score(a["id"])
        self.assertEqual(first, 48)  # 80% x reliability 60%
        for _ in range(5):
            self.intel.add("203.0.113.45", source="feed-a", confidence=80)
        self.assertEqual(self.intel.score(a["id"]), first)
        self.intel.add("203.0.113.45", source="honeypot", confidence=80)
        self.assertEqual(self.intel.score(a["id"]), 73)  # 1 - 0.52 x 0.52
        self.assertEqual(self.intel.get(a["id"])["sightings"], 7)

    def test_scores_fade_by_kind(self):
        ip = self.intel.add("203.0.113.45", confidence=100, source="s")
        h = self.intel.add(HASH, confidence=100, source="s")
        self.intel.set_source("s", 100)
        self.now = NOW + timedelta(days=14)
        self.assertEqual(self.intel.score(ip["id"]), 50)  # an address halves in two weeks
        self.assertGreater(self.intel.score(h["id"]), 95)  # a file hash barely fades
        self.now = NOW + timedelta(days=120)
        self.assertEqual(self.intel.expire(), 1)
        self.assertEqual(self.intel.get(ip["id"])["status"], "expired")
        self.intel.add("203.0.113.45", confidence=100, source="s")  # seen again: active again
        self.assertEqual(self.intel.get(ip["id"])["status"], "active")

    def test_source_reliability_rescores(self):
        a = self.intel.add("evil.example", source="tips", confidence=100)
        self.assertEqual(self.intel.score(a["id"]), 60)
        self.intel.set_source("tips", 20)
        self.assertEqual(self.intel.get(a["id"])["score"], 20)

    def test_allowlist_and_private_addresses(self):
        self.assertIn("private", self.intel.add("192.168.1.10")["skipped"])
        self.intel.add("cdn.good.example", confidence=90)
        self.intel.allow("good.example", note="our CDN")
        self.assertEqual(self.intel.check("cdn.good.example")["verdict"], "allowlisted")
        self.assertIn("skipped", self.intel.add("https://files.good.example/x.zip"))
        self.intel.allow("198.51.100.0/24")
        self.assertEqual(self.intel.check("198.51.100.200")["verdict"], "allowlisted")

    def test_check_uses_networks_parents_and_hosts(self):
        self.intel.set_source("s", 100)
        self.intel.add("203.0.113.0/28", source="s", confidence=100)
        self.intel.add("evil.example", source="s", confidence=100)
        r = self.intel.check("203.0.113.9")
        self.assertEqual((r["verdict"], r["score"]), ("known bad", 80))
        self.assertIn("inside 203.0.113.0/28", r["reasons"][0])
        self.assertEqual(self.intel.check("a.b.evil.example")["verdict"], "known bad")
        self.assertEqual(self.intel.check("https://login.evil.example/x")["matches"][0]["how"], "under evil.example")
        self.assertEqual(self.intel.check("203.0.113.99")["verdict"], "unknown")
        self.assertEqual(self.intel.check("nonsense value")["verdict"], "invalid")
        self.assertEqual(len(self.intel.status()["checks"]), 4)  # an invalid value is not recorded

    def test_unknown_but_suspicious_looking(self):
        r = self.intel.check("https://secure-account-verify-login.example/signin.php")
        self.assertEqual(r["verdict"], "unknown")
        self.assertTrue(any("Not known, but" in x for x in r["reasons"]))

    def test_relations(self):
        u = self.intel.add("https://evil.example/drop/payload.exe", source="s")
        dom = self.store.one("SELECT id FROM indicators WHERE value = 'evil.example'")
        self.assertIsNotNone(dom)
        related = self.intel.get(u["id"])["related"]
        self.assertEqual((related[0]["value"], related[0]["relation"]), ("evil.example", "hosted-on"))
        self.assertEqual(self.intel.get(dom["id"])["related"][0]["direction"], "in")

    def test_false_positive(self):
        a = self.intel.add("203.0.113.45", confidence=90)
        self.intel.mark(a["id"], "false-positive", "our scanner")
        self.assertEqual(self.intel.check("203.0.113.45")["verdict"], "unknown")

    def test_ingest_csv_feed(self):
        res = self.intel.ingest_file(ROOT / "examples" / "feed.csv", source="lab-feed")
        self.assertEqual(res["added"], 5)
        self.assertEqual([s["value"] for s in res["skipped"]], ["192.168.1.10"])
        self.assertEqual(len(res["invalid"]), 1)
        r = self.store.one("SELECT * FROM indicators WHERE value = '203.0.113.45'")
        self.assertEqual(json.loads(r["tags"]), ["scanner", "ssh-bruteforce"])
        self.assertEqual(r["first_seen"], "2026-12-18T09:12:00+00:00")
        with self.assertRaises(ValueError):
            parse_csv("a,b\n1,2\n")

    def test_ingest_report_relates_what_was_seen_together(self):
        res = self.intel.ingest_file(ROOT / "examples" / "report.txt", source="incident-2026-12-20")
        self.assertEqual(res["skipped"][0]["value"], "10.0.0.5")
        h = self.store.one("SELECT id FROM indicators WHERE value = ?", HASH)
        kinds = {r["relation"] for r in self.intel.get(h["id"])["related"]}
        self.assertEqual(kinds, {"seen-with"})
        self.assertLessEqual(self.intel.score(h["id"]), 36)  # text reports count for at most 60% confidence

    def test_stix_round_trip(self):
        self.intel.ingest_file(ROOT / "examples" / "feed.csv", source="lab-feed")
        b = stix.bundle(self.intel)
        kinds = {o["type"] for o in b["objects"]}
        self.assertEqual(kinds, {"indicator", "relationship"})
        pats = {o["pattern"] for o in b["objects"] if o["type"] == "indicator"}
        self.assertIn("[ipv4-addr:value = '203.0.113.45']", pats)
        self.assertIn(f"[file:hashes.'SHA-256' = '{HASH}']", pats)
        self.assertEqual(stix.pattern("url", "https://x.example/a'b"), "[url:value = 'https://x.example/a\\'b']")
        other = Intel(Store(str(Path(self.tmp.name) / "other.db")), clock=lambda: self.now)
        res = other.ingest_stix(b, "partner")
        self.assertEqual(res["indicators"], len([o for o in b["objects"] if o["type"] == "indicator"]))
        self.assertTrue(other.s.q("SELECT 1 FROM relations"))
        other.s.close()

    def test_csv_export_never_a_formula(self):
        self.store.run("INSERT INTO indicators (kind, value, first_seen, last_seen, score) VALUES ('domain', '=cmd.example', 'x', 'x', 50)")
        self.assertIn("'=cmd.example", stix.to_csv(self.intel))

    def test_cli(self):
        db = ["--db", str(Path(self.tmp.name) / "cli.db")]
        self.assertEqual(main(db + ["ingest", str(ROOT / "examples" / "feed.csv")]), 0)
        self.assertEqual(main(db + ["add", "203.0.113.46", "--confidence", "80"]), 0)
        self.assertEqual(main(db + ["check", "203.0.113.46"]), 1)  # suspicious: one source at default reliability
        self.assertEqual(main(db + ["check", "unknown.example"]), 0)


if __name__ == "__main__":
    unittest.main()
