"""python -m threatintel <command>   (each takes --db, default threatintel.db)

  add VALUE [--kind K] [--source S] [--confidence 0-100] [--asset HOST] [--tag T]   one sighting
  ingest FILE [--source S] [--confidence N]     a feed or report: .csv, .json (STIX 2.1 or a list) or any text
  extract FILE                                  list the indicators in a text file without saving them
  check VALUE...                                is it known? (also its networks, parent domains or host)
  list [--kind K] [--band high|medium|low] [--search TEXT]
  show ID                                       one indicator: sightings, assets, related indicators
  relate ID ID [--kind K]                       record that two indicators belong together
  source NAME RELIABILITY                       how far to trust a source (0-100, default 60)
  allow VALUE [--note N]                        never flag this value (or network, or domain and below)
  false-positive ID [--note N]                  mark an indicator as a mistake
  expire                                        rescore everything; faded indicators become expired
  export [--format stix|csv] [--min-score N] [--out FILE]
  serve [--port 8767]                           the dashboard, on this computer only
"""
from __future__ import annotations

import argparse
import json
import sys

from . import indicators as ind
from . import stix
from .intel import Intel
from .server import serve
from .store import Store


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="threatintel", description="Threat intelligence and indicator (IOC) management.")
    ap.add_argument("--db", default="threatintel.db")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add")
    a.add_argument("value")
    a.add_argument("--kind")
    a.add_argument("--source", default="manual")
    a.add_argument("--confidence", type=int, default=70)
    a.add_argument("--asset")
    a.add_argument("--note")
    a.add_argument("--tag", action="append", default=[])
    i = sub.add_parser("ingest")
    i.add_argument("file")
    i.add_argument("--source")
    i.add_argument("--confidence", type=int, default=70)
    e = sub.add_parser("extract")
    e.add_argument("file")
    c = sub.add_parser("check")
    c.add_argument("values", nargs="+")
    ls = sub.add_parser("list")
    ls.add_argument("--kind", default="")
    ls.add_argument("--band", default="")
    ls.add_argument("--search", default="")
    sh = sub.add_parser("show")
    sh.add_argument("id", type=int)
    r = sub.add_parser("relate")
    r.add_argument("a", type=int)
    r.add_argument("b", type=int)
    r.add_argument("--kind", default="related-to")
    so = sub.add_parser("source")
    so.add_argument("name")
    so.add_argument("reliability", type=int)
    al = sub.add_parser("allow")
    al.add_argument("value")
    al.add_argument("--kind")
    al.add_argument("--note", default="")
    fp = sub.add_parser("false-positive")
    fp.add_argument("id", type=int)
    fp.add_argument("--note", default="")
    sub.add_parser("expire")
    ex = sub.add_parser("export")
    ex.add_argument("--format", choices=["stix", "csv"], default="stix")
    ex.add_argument("--min-score", type=int, default=1)
    ex.add_argument("--out")
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=8767)
    args = ap.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    if args.cmd == "extract":
        with open(args.file, encoding="utf-8-sig", errors="replace") as f:
            for kind, value in ind.extract(f.read()):
                print(f"{kind:7} {ind.defang(kind, value)}")
        return 0
    if args.cmd == "serve":
        serve(args.db, args.port)
        return 0
    store = Store(args.db)
    intel = Intel(store)
    try:
        if args.cmd == "add":
            res = intel.add(args.value, args.kind, args.source, args.confidence, asset=args.asset, note=args.note, tags=args.tag)
            print(f"Skipped {res['value']}: {res['skipped']}." if "skipped" in res else
                  f"{'New' if res['new'] else 'Seen again'}: {res['kind']} {ind.defang(res['kind'], res['value'])} (#{res['id']}), score {intel.score(res['id'])}.")
        elif args.cmd == "ingest":
            res = intel.ingest_file(args.file, args.source, args.confidence)
            print(f"{res['added']} sightings of {res['indicators']} indicators; {len(res['skipped'])} skipped (allowlisted or private), {len(res['invalid'])} invalid.")
            for x in res["invalid"][:10]:
                print(f"  invalid: {x['value']} ({x['why']})")
        elif args.cmd == "check":
            worst = 0
            for v in args.values:
                res = intel.check(v)
                worst = max(worst, res["score"])
                print(f"{res['verdict'].upper():12} {res['score']:3}  {res.get('defanged', v)}")
                for why in res["reasons"]:
                    print(f"               {why}")
            return 2 if worst >= 70 else 1 if worst >= 40 else 0
        elif args.cmd == "list":
            for r in intel.search(args.search, args.kind, args.band):
                print(f"#{r['id']:<5} {r['score']:3} {r['band']:6} {r['kind']:7} {ind.defang(r['kind'], r['value'])}  last seen {r['last_seen'][:10]}  {r['status']}")
        elif args.cmd == "show":
            r = intel.get(args.id)
            if not r:
                print("No such indicator.")
                return 1
            print(json.dumps(r, indent=2))
        elif args.cmd == "relate":
            intel.relate(args.a, args.b, args.kind)
            print("Related.")
        elif args.cmd == "source":
            intel.set_source(args.name, args.reliability)
            print(f"{args.name}: reliability {args.reliability}; its indicators were rescored.")
        elif args.cmd == "allow":
            k, v = intel.allow(args.value, args.kind, args.note)
            print(f"Allowlisted {k} {v}.")
        elif args.cmd == "false-positive":
            intel.mark(args.id, "false-positive", args.note)
            print(f"#{args.id} marked as a false positive.")
        elif args.cmd == "expire":
            print(f"{intel.expire()} indicators faded and were marked expired.")
        elif args.cmd == "export":
            text = json.dumps(stix.bundle(intel, args.min_score), indent=2) if args.format == "stix" else stix.to_csv(intel, args.min_score)
            if args.out:
                with open(args.out, "w", encoding="utf-8", newline="") as f:
                    f.write(text)
                print(f"Wrote {args.out}.")
            else:
                print(text)
    except ValueError as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
