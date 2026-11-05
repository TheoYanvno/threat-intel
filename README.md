# 🕵️ ThreatIntel

Threat intelligence and IOC management: collect indicators, remove duplicates, enrich them, score confidence and show how they relate.

**Status:** in planning. Code is on the way.

## Planned features

- Ingest IPs, domains, URLs and file hashes with source, time and confidence
- Deduplicate indicators and keep where each came from and when it was first and last seen
- Enrich indicators with local context and optional APIs, within their terms and rate limits
- Show relationships between indicators, alerts and assets
- STIX/TAXII-style export

## Built with

Python, FastAPI, PostgreSQL, Redis, STIX/TAXII concepts

## Responsible use

Built for learning and defense. Run it only on systems, networks and accounts you own or are authorized to test.

## Credits

Built with help from AI coding tools; every feature is reviewed and tested before it ships.

## License

MIT. See [LICENSE](LICENSE).
