"""Indicators of compromise: what kind each value is, one normal spelling for each, and pulling them out of text.

Every value is normalized before it's stored, so "HXXPS://Evil[.]Example/a#x", "https://evil.example/a" and
"https://evil.example:443/a" are the same indicator, and so are "::ffff:203.0.113.9" and "203.0.113.9".
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlsplit, urlunsplit

KINDS = ("ip", "cidr", "domain", "url", "email", "md5", "sha1", "sha256")
HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}

# Never treated as threats: this computer, private networks, link-local and multicast addresses.
SAFE_NETWORKS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]

# Endings that look like domains in text but are almost always file names.
FILE_ENDINGS = set("exe dll sys pdf doc docx xls xlsx xlsm ppt pptx zip rar 7z gz tar js py txt png jpg jpeg gif bmp html htm php json xml csv "
                   "log sh ps1 bat cmd vbs jar msi iso img bin dat tmp lnk scr md yml yaml ini cfg conf db".split())

_REFANG = [(re.compile(r"\bhxxp", re.I), "http"), (re.compile(r"\bfxp\b", re.I), "ftp"), (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I), "."),
           (re.compile(r"\[:\]"), ":"), (re.compile(r"\[@\]|\[at\]|\(at\)", re.I), "@"), (re.compile(r"\[/\]"), "/")]
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_HEX = re.compile(r"^[0-9a-f]+$")


def refang(text: str) -> str:
    """Undo the usual defanging (hxxp, [.], [at]) so a shared report can be read as written."""
    for pattern, repl in _REFANG:
        text = pattern.sub(repl, text)
    return text


def defang(kind: str, value: str) -> str:
    """A spelling that can be pasted into email or chat without becoming a live link."""
    if kind in ("ip", "cidr", "domain"):
        return value.replace(".", "[.]")
    if kind == "url":
        return re.sub(r"^http", "hxxp", value).replace(".", "[.]")
    if kind == "email":
        return value.replace("@", "[@]").replace(".", "[.]")
    return value


def _domain(value: str) -> str:
    v = value.strip().strip(".").lower()
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError as e:
        raise ValueError(f"not a valid domain: {value}") from e
    labels = v.split(".")
    if len(labels) < 2 or len(v) > 253 or not all(_LABEL.match(x) for x in labels) or not re.match(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]+)$", labels[-1]):
        raise ValueError(f"not a valid domain: {value}")
    return v


def _ip(value: str) -> str:
    ip = ipaddress.ip_address(value.strip().strip("[]"))
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def guess(value: str) -> str:
    v = value.strip()
    if "://" in v:
        return "url"
    if "@" in v:
        return "email"
    if "/" in v:
        return "cidr"
    try:
        _ip(v)
        return "ip"
    except ValueError:
        pass
    if _HEX.match(v.lower()) and len(v) in HASH_LENGTHS:
        return HASH_LENGTHS[len(v)]
    return "domain"


def normalize(value: str, kind: str | None = None) -> tuple[str, str]:
    """(kind, normal spelling). Raises ValueError for anything that isn't a valid indicator."""
    v = refang(str(value)).strip().strip("'\"<>")
    if not v:
        raise ValueError("empty value")
    kind = (kind or guess(v)).lower()
    if kind in ("ipv4", "ipv6", "ip-address", "ipv4-addr", "ipv6-addr"):
        kind = "ip"
    if kind in ("hostname", "domain-name", "fqdn"):
        kind = "domain"
    if kind in ("sha-256", "sha-1"):
        kind = kind.replace("-", "")
    if kind not in KINDS:
        raise ValueError(f"unknown kind: {kind}")
    if kind == "ip":
        return kind, _ip(v)
    if kind == "cidr":
        net = ipaddress.ip_network(v, strict=False)
        return ("ip", str(net.network_address)) if net.num_addresses == 1 else (kind, str(net))
    if kind == "domain":
        return kind, _domain(v)
    if kind == "email":
        local, _, dom = v.rpartition("@")
        if not local or len(local) > 64 or re.search(r"\s", local):
            raise ValueError(f"not a valid email address: {value}")
        return kind, f"{local}@{_domain(dom)}"
    if kind == "url":
        parts = urlsplit(v)
        if parts.scheme.lower() not in ("http", "https", "ftp") or not parts.hostname:
            raise ValueError(f"not a web address: {value}")
        host = parts.hostname
        try:
            host = _ip(host)
            host = f"[{host}]" if ":" in host else host
        except ValueError:
            host = _domain(host)
        port = parts.port
        default = {"http": 80, "https": 443, "ftp": 21}[parts.scheme.lower()]
        netloc = host if port in (None, default) else f"{host}:{port}"
        return kind, urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))
    h = v.lower()
    if not _HEX.match(h) or HASH_LENGTHS.get(len(h)) != kind:
        raise ValueError(f"not a valid {kind}: {value}")
    return kind, h


def url_host(url: str) -> tuple[str, str]:
    """The (kind, value) of a normalized URL's host: an ip or a domain."""
    host = urlsplit(url).hostname or ""
    try:
        return "ip", _ip(host)
    except ValueError:
        return "domain", host


def is_safe_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    return any(ip in n for n in SAFE_NETWORKS if n.version == ip.version)


def parent_domains(domain: str) -> list[str]:
    """a.b.evil.example -> [b.evil.example, evil.example] (not the bare TLD)."""
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(1, len(labels) - 1)]


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def context(kind: str, value: str) -> dict:
    """Local enrichment, with no lookups: what can be told from the value itself."""
    out: dict = {}
    if kind == "ip":
        ip = ipaddress.ip_address(value)
        out["version"] = ip.version
        out["scope"] = "private or local" if is_safe_ip(value) else ("global" if ip.is_global else "reserved")
    elif kind == "cidr":
        net = ipaddress.ip_network(value)
        out["addresses"] = net.num_addresses
    elif kind in ("domain", "email", "url"):
        host = value.split("@")[-1] if kind == "email" else (url_host(value)[1] if kind == "url" else value)
        labels = host.split(".")
        out["tld"] = labels[-1]
        signs = []
        if any(x.startswith("xn--") for x in labels):
            signs.append("internationalized (punycode) name, which can imitate a real one")
        first = labels[0]
        if len(first) >= 20 and entropy(first) > 3.5:
            signs.append("long random-looking name, typical of generated domains")
        if sum(ch.isdigit() for ch in first) >= 5:
            signs.append("many digits in the name")
        if host.count("-") >= 3:
            signs.append("many hyphens, common in look-alike names")
        if kind == "url":
            path = urlsplit(value).path.lower()
            if re.search(r"\.(exe|scr|js|vbs|ps1|hta|bat|msi|iso|lnk)$", path):
                signs.append("links straight to a program or script")
            if re.search(r"(login|signin|verify|account|password|update)", path + urlsplit(value).query.lower()):
                signs.append("sign-in or account words in the address, common in phishing")
        if signs:
            out["signs"] = signs
    return out


_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`]+", re.I)
_EMAIL_RE = re.compile(r"\b[a-z0-9._%+-]{1,64}@(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}\b", re.I)
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.])")
_IPV6_RE = re.compile(r"(?<![0-9a-f:])(?:[0-9a-f]{1,4}:){2,7}(?::|[0-9a-f]{1,4})(?:/\d{1,3})?(?![0-9a-f:])", re.I)
_HASH_RE = re.compile(r"\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.I)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]+)\b", re.I)


def extract(text: str) -> list[tuple[str, str]]:
    """Every indicator in a piece of text (a report, an email, a log), normalized, in order, without repeats.
    Domains inside web and email addresses aren't listed twice; names that end like files (invoice.pdf) are skipped."""
    text = refang(text)
    found: list[tuple[str, str]] = []

    def add(kind, value):
        try:
            item = normalize(value, kind)
        except ValueError:
            return
        if item not in found:
            found.append(item)

    rest = text
    for rx, kind in ((_URL_RE, "url"), (_EMAIL_RE, "email")):
        for m in rx.finditer(rest):
            add(kind, m.group(0).rstrip(".,;:!?)]}'\""))
        rest = rx.sub(" ", rest)
    for m in _IPV4_RE.finditer(rest):
        add("cidr" if "/" in m.group(0) else "ip", m.group(0))
    for m in _IPV6_RE.finditer(rest):
        add("cidr" if "/" in m.group(0) else "ip", m.group(0))
    for m in _HASH_RE.finditer(rest):
        add(HASH_LENGTHS[len(m.group(0))], m.group(0))
    rest = _HASH_RE.sub(" ", _IPV4_RE.sub(" ", rest))
    for m in _DOMAIN_RE.finditer(rest):
        if m.group(0).rsplit(".", 1)[-1].lower() not in FILE_ENDINGS:
            add("domain", m.group(0))
    return found
