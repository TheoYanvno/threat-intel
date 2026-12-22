# 🕵️ ThreatIntel

Threat intelligence and IOC management: collect indicators, remove duplicates, enrich them, score how sure you are and show how they relate.

## Features

- **Eight kinds of indicator:** IP addresses, networks (CIDR), domains, web addresses, email addresses, and MD5, SHA-1 and SHA-256 file hashes. Each value is normalized before it's stored, so `HXXPS://Evil[.]Example:443/a#x` and `https://evil.example/a` are the same indicator, IPv4-mapped IPv6 addresses become IPv4, and internationalized domains are stored as punycode. Invalid values are refused with the reason.
- **Ingest anything:** CSV feeds (it finds the value, type, confidence, date, tags and note columns by name), STIX 2.1 bundles (indicators and their relationships), JSON lists, or plain text. From a report or an email it extracts every indicator, undoing defanging (`hxxp`, `[.]`, `[at]`) and skipping file names like `invoice.pdf.exe`.
- **No duplicates, full history:** one row per indicator, with every sighting kept: which source, when, how confident, where it was seen (an asset), and from which report. First and last seen are always right, even when an older feed arrives late.
- **A confidence score (0–100) that ages:** each sighting counts for its confidence times its source's reliability, halved every half-life. An IP address goes stale in about two weeks, a domain in two months, a file hash in a year. Only the strongest sighting from each source counts, so one feed repeating itself doesn't inflate the score, but independent sources do. Change how much you trust a source and every indicator it reported is rescored. Faded indicators are marked expired, not deleted, and come back if they're seen again.

| Score | Verdict |
|---|---|
| 70–100 | known bad |
| 40–69 | suspicious |
| 1–39 | weak signal |
| 0 | unknown |

- **Checking:** paste addresses, domains, links or hashes (defanged is fine) and get a verdict with reasons. An address is also checked against the networks it's in, a domain against its parent domains, and a web or email address against its host. Values that aren't known but look suspicious say why: punycode look-alikes, long random-looking names, links straight to a program, sign-in words in the address. `check` exits 2 for known bad and 1 for suspicious, so scripts can use it.
- **Relations:** a web address is linked to its host and an email address to its domain automatically, indicators from the same small report are linked as "seen with", and you can link any two yourself.
- **Local enrichment, no lookups:** an address's scope (private, global or reserved), a domain's TLD and the warning signs above. Nothing is sent anywhere.
- **Allowlist and false positives:** private and local addresses are never flagged, and you can allowlist an address, a network, or a domain and everything under it. Mark a mistake as a false positive and it stops counting.
- **Sharing:** export a STIX 2.1 bundle (stable ids, patterns and relationships) or a CSV that can't turn into a spreadsheet formula.
- **A React dashboard** on this computer only: the check box, every indicator with filters, each one's sightings, assets and related indicators, and how far each source is trusted.

## Run it

Works on Windows, macOS and Linux with Python 3.10 or newer; nothing to install.

```
python -m threatintel ingest examples\feed.csv --source lab-feed
python -m threatintel ingest examples\report.txt --source incident-2026-12-20
python -m threatintel source lab-feed 85              # trust this feed more (0-100, default 60)
python -m threatintel check 203.0.113.9 hxxps://login-verify-account[.]example/x
python -m threatintel list --band high
python -m threatintel show 5
python -m threatintel allow cdn.good.example --note "our CDN"
python -m threatintel expire                          # daily: faded indicators become expired
python -m threatintel export --format stix --out shared.json
python -m threatintel serve                           # http://127.0.0.1:8767
```

Every command takes `--db FILE` (default `threatintel.db`). Tests: `python -m unittest discover tests`. To rebuild the dashboard: `npm install` then `npm run build`.

## Built with

Python (standard library: `ipaddress`, `sqlite3`, `http.server`), SQLite, STIX 2.1, React, esbuild

## Responsible use

Built for learning and defense. Share indicators only within the terms of the feeds they came from, and treat a score as a lead to check, not proof.

## Credits

Built with help from AI coding tools; every feature is reviewed and tested before it ships.

## License

MIT. See [LICENSE](LICENSE).
