"""Additional passive sources that are not part of the vendored engine.

Everything here is free. ``crawl`` needs no credentials and makes a single request
to the root page; the rest use free-tier API keys configured through environment
variables and are only queried when the matching key is present.
"""

from __future__ import annotations

import json
import os
import re
import urllib.parse
from collections.abc import Iterable

from .vendor import sefofinder_core as sf

#: Source id -> environment variable holding its free API key.
KEYED: dict[str, str] = {
    "otx": "OTX_API_KEY",
    "chaos": "CHAOS_API_KEY",
    "virustotal": "VT_API_KEY",
    "shodan": "SHODAN_API_KEY",
    "fullhunt": "FULLHUNT_API_KEY",
    "binaryedge": "BINARYEDGE_API_KEY",
    "leakix": "LEAKIX_API_KEY",
    "netlas": "NETLAS_API_KEY",
    "c99": "C99_API_KEY",
    "hunterhow": "HUNTERHOW_API_KEY",
}

EXTRA_SOURCE_INFO = {
    "crawl": sf.SourceInfo("Root page crawl", "In-scope hosts linked from the homepage"),
    "ctlogs": sf.SourceInfo("CT Logs search", "Certificate Transparency search, crt.sh compatible"),
    "dnsrift": sf.SourceInfo("DNSRift", "Passive DNS index, 3B+ records"),
    "otx": sf.SourceInfo("AlienVault OTX", "Passive DNS from OTX pulses", "OTX_API_KEY (free)"),
    "chaos": sf.SourceInfo("ProjectDiscovery Chaos", "Curated public bug-bounty dataset", "CHAOS_API_KEY (free)"),
    "virustotal": sf.SourceInfo("VirusTotal", "Passive DNS from VirusTotal", "VT_API_KEY (free tier)"),
    "shodan": sf.SourceInfo("Shodan DNS", "Shodan's domain DNS index", "SHODAN_API_KEY"),
    "fullhunt": sf.SourceInfo("FullHunt", "Attack surface index", "FULLHUNT_API_KEY (free tier)"),
    "binaryedge": sf.SourceInfo("BinaryEdge", "Internet scan data", "BINARYEDGE_API_KEY (free tier)"),
    "leakix": sf.SourceInfo("LeakIX", "Exposed services and leak index", "LEAKIX_API_KEY (free)"),
    "netlas": sf.SourceInfo("Netlas", "Internet-wide scan index", "NETLAS_API_KEY (free tier)"),
    "internetdb": sf.SourceInfo("Shodan InternetDB", "Hostnames observed on the apex IPs"),
    "c99": sf.SourceInfo("C99 Subdomain Finder", "Aggregated passive DNS", "C99_API_KEY (free tier)"),
    "hunterhow": sf.SourceInfo("Hunter.how", "Cyberspace search engine", "HUNTERHOW_API_KEY (free tier)"),
}

LINK_RE = re.compile(r"""(?:href|src)\s*=\s*["']([^"'#]+)["']""", re.I)
MAX_LINKS = 4000


def _key(source: str) -> str:
    key = os.environ.get(KEYED[source], "").strip()
    if not key:
        raise sf.SourceError(f"{KEYED[source]} is not set — this source is skipped until you add a free key")
    return key


def _fetch_json(url: str, timeout: float, deadline: float | None, headers: dict[str, str] | None = None) -> dict:
    body = sf._fetch(url, timeout, deadline=deadline, headers=headers)
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise sf.SourceError("invalid JSON response") from exc
    if not isinstance(data, dict):
        raise sf.SourceError("unexpected response shape")
    return data


def _fqdn(value: str, root: str) -> str:
    value = (value or "").strip().lower().rstrip(".")
    if not value:
        return ""
    return value if value.endswith("." + root) or value == root else f"{value}.{root}"


def query_crawl(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    """Fetch the root page once and keep every in-scope host it links or embeds."""
    last_error: Exception | None = None
    for scheme in ("https", "http"):
        base = f"{scheme}://{root}/"
        try:
            body = sf._fetch(base, timeout, deadline=deadline)
        except sf.SourceError as exc:
            last_error = exc
            continue
        text = body.decode("utf-8", errors="replace")
        hosts: list[str] = []
        for raw in LINK_RE.findall(text)[:MAX_LINKS]:
            url = urllib.parse.urljoin(base, raw.strip().replace("&amp;", "&"))
            if not url.startswith(("http://", "https://")):
                continue
            host = urllib.parse.urlsplit(url).hostname
            if host:
                hosts.append(host)
        return sf._clean_names(hosts, root)
    raise sf.SourceError(f"root page did not respond ({last_error})")


def query_otx(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    key = _key("otx")
    names: list[str] = []
    for page in range(1, 4):  # the free tier answers a few pages per minute
        url = (
            f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(root)}/passive_dns"
            f"?page={page}"
        )
        try:
            data = _fetch_json(url, timeout, deadline, {"X-OTX-API-KEY": key})
        except sf.SourceError:
            if names:
                break
            raise
        for row in data.get("passive_dns") or []:
            if isinstance(row, dict):
                names.append(str(row.get("hostname") or ""))
        if not data.get("has_next"):
            break
    return sf._clean_names(names, root)


def query_chaos(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    key = _key("chaos")
    url = f"https://dns.projectdiscovery.io/dns/{urllib.parse.quote(root)}/subdomains"
    data = _fetch_json(url, timeout, deadline, {"Authorization": key})
    names = [_fqdn(str(item), root) for item in data.get("subdomains") or []]
    return sf._clean_names(names, root)


def query_virustotal(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    key = _key("virustotal")
    url = f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(root)}/subdomains?limit=40"
    names: list[str] = []
    for _ in range(2):  # 40 per page; the free tier allows four requests per minute
        try:
            data = _fetch_json(url, timeout, deadline, {"x-apikey": key})
        except sf.SourceError:
            if names:
                break
            raise
        for item in data.get("data") or []:
            if isinstance(item, dict):
                names.append(str(item.get("id") or ""))
        url = (data.get("links") or {}).get("next") or ""
        if not url:
            break
    return sf._clean_names(names, root)


def query_shodan(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    key = _key("shodan")
    url = f"https://api.shodan.io/dns/domain/{urllib.parse.quote(root)}?key={urllib.parse.quote(key)}"
    data = _fetch_json(url, timeout, deadline)
    names = [_fqdn(str(item), root) for item in data.get("subdomains") or []]
    for record in data.get("data") or []:
        if isinstance(record, dict):
            names.append(str(record.get("subdomain") or ""))
    return sf._clean_names(names, root)


def query_dnsrift(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    """DNSRift's passive DNS index — 3B+ records, free without a key."""
    url = f"https://api.dnsrift.net/subdomain-lookup?domain={urllib.parse.quote(root)}"
    data = _fetch_json(url, timeout, deadline)
    names = [str(item) for item in data.get("subdomains") or []]
    return sf._clean_names(names, root)


def query_ctlogs(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    """ctlogs.dev: a fast, keyless Certificate Transparency search (crt.sh API shape)."""
    names: list[str] = []
    cursor = ""
    for _ in range(5):
        params = {"q": f"%.{root}", "output": "json"}
        if cursor:
            params["cursor"] = cursor
        url = "https://ctlogs.dev/search?" + urllib.parse.urlencode(params)
        try:
            data = _fetch_json(url, timeout, deadline)
        except sf.SourceError:
            if names:
                break
            raise
        for row in data.get("rows") or []:
            if not isinstance(row, dict):
                continue
            names.extend(str(item) for item in row.get("matches") or [])
            if row.get("match"):
                names.append(str(row["match"]))
        cursor = str(data.get("next_cursor") or "")
        if not data.get("has_next") or not cursor:
            break
    return sf._clean_names(names, root)


def query_fullhunt(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    key = _key("fullhunt")
    url = f"https://fullhunt.io/api/v1/domain/{urllib.parse.quote(root)}/subdomains"
    data = _fetch_json(url, timeout, deadline, {"X-API-KEY": key})
    names = [str(item) for item in data.get("hosts") or data.get("subdomains") or []]
    return sf._clean_names(names, root)


def query_binaryedge(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    key = _key("binaryedge")
    url = f"https://api.binaryedge.io/v2/query/domains/subdomain/{urllib.parse.quote(root)}"
    data = _fetch_json(url, timeout, deadline, {"X-Key": key})
    names = [str(item) for item in data.get("events") or []]
    return sf._clean_names(names, root)


def query_leakix(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    key = _key("leakix")
    body = sf._fetch(
        f"https://leakix.net/api/subdomains/{urllib.parse.quote(root)}",
        timeout,
        deadline=deadline,
        headers={"api-key": key},
    )
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise sf.SourceError("invalid JSON response") from exc
    names: list[str] = []
    if isinstance(data, list):
        for row in data:
            if isinstance(row, dict):
                names.append(str(row.get("subdomain") or row.get("host") or row.get("name") or ""))
            elif isinstance(row, str):
                names.append(row)
    elif isinstance(data, dict):
        names = [str(item) for item in data.get("subdomains") or []]
    return sf._clean_names([_fqdn(name, root) for name in names], root)


def query_netlas(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    key = _key("netlas")
    params = urllib.parse.urlencode({"q": f"domain:{root}", "fields": "domain", "size": 200})
    data = _fetch_json(f"https://app.netlas.io/api/domains/?{params}", timeout, deadline, {"X-API-Key": key})
    names: list[str] = []
    for item in data.get("items") or []:
        if isinstance(item, dict):
            record = item.get("data") if isinstance(item.get("data"), dict) else item
            names.append(str(record.get("domain") or record.get("host") or ""))
    return sf._clean_names(names, root)


def _resolve_ips(host: str) -> list[str]:
    """Resolve a hostname to its IPv4/IPv6 addresses, silently tolerating failures."""
    import socket

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return []
    seen: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in seen:
            seen.append(addr)
    return seen


def query_internetdb(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    """Shodan's keyless InternetDB: hostnames Shodan has seen on the apex addresses."""
    names: list[str] = []
    ips: list[str] = []
    for host in (root, f"www.{root}"):
        for addr in _resolve_ips(host):
            if addr not in ips:
                ips.append(addr)
    for addr in ips[:6]:
        try:
            data = _fetch_json(f"https://internetdb.shodan.io/{urllib.parse.quote(addr)}", timeout, deadline)
        except sf.SourceError:
            continue
        names.extend(str(item) for item in data.get("hostnames") or [])
    return sf._clean_names(names, root)


def query_c99(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    key = _key("c99")
    params = urllib.parse.urlencode({"key": key, "domain": root, "json": ""})
    body = sf._fetch(f"https://api.c99.nl/subdomainfinder?{params}", timeout, deadline=deadline).decode(
        "utf-8", errors="replace"
    )
    try:
        data = json.loads(body)
    except json.JSONDecodeError as exc:
        raise sf.SourceError(body.strip()[:120] or "invalid JSON response") from exc
    if isinstance(data, dict) and data.get("success") is False:
        raise sf.SourceError(str(data.get("error") or "request rejected")[:120])
    rows = data.get("subdomains") if isinstance(data, dict) else data
    names = [str(item) for item in rows or [] if str(item).lower() not in {"success", "true"}]
    return sf._clean_names([_fqdn(name, root) for name in names], root)


def query_hunterhow(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    key = _key("hunterhow")
    params = urllib.parse.urlencode({"api_key": key, "query": f"domain:{root}", "page": 1, "page_size": 100})
    data = _fetch_json(f"https://api.hunter.how/search?{params}", timeout, deadline)
    if isinstance(data, dict) and data.get("code") not in (None, 200, 0):
        raise sf.SourceError(str(data.get("message") or "request rejected")[:120])
    names: list[str] = []
    payload = data.get("data") if isinstance(data, dict) else data
    rows = payload.get("list") if isinstance(payload, dict) else payload
    for row in rows or []:
        if isinstance(row, dict):
            names.append(str(row.get("domain") or row.get("host") or ""))
        elif isinstance(row, str):
            names.append(row)
    return sf._clean_names([_fqdn(name, root) for name in names if name], root)


EXTRA_SOURCES = {
    "crawl": query_crawl,
    "internetdb": query_internetdb,
    "ctlogs": query_ctlogs,
    "dnsrift": query_dnsrift,
    "otx": query_otx,
    "chaos": query_chaos,
    "virustotal": query_virustotal,
    "shodan": query_shodan,
    "fullhunt": query_fullhunt,
    "binaryedge": query_binaryedge,
    "leakix": query_leakix,
    "netlas": query_netlas,
    "c99": query_c99,
    "hunterhow": query_hunterhow,
}


def keyed_status(names: Iterable[str]) -> dict[str, bool]:
    return {name: bool(os.environ.get(KEYED[name], "").strip()) for name in names if name in KEYED}
