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
}

EXTRA_SOURCE_INFO = {
    "crawl": sf.SourceInfo("Root page crawl", "In-scope hosts linked from the homepage"),
    "otx": sf.SourceInfo("AlienVault OTX", "Passive DNS from OTX pulses", "OTX_API_KEY (free)"),
    "chaos": sf.SourceInfo("ProjectDiscovery Chaos", "Curated public bug-bounty dataset", "CHAOS_API_KEY (free)"),
    "virustotal": sf.SourceInfo("VirusTotal", "Passive DNS from VirusTotal", "VT_API_KEY (free tier)"),
    "shodan": sf.SourceInfo("Shodan DNS", "Shodan's domain DNS index", "SHODAN_API_KEY"),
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


EXTRA_SOURCES = {
    "crawl": query_crawl,
    "otx": query_otx,
    "chaos": query_chaos,
    "virustotal": query_virustotal,
    "shodan": query_shodan,
}


def keyed_status(names: Iterable[str]) -> dict[str, bool]:
    return {name: bool(os.environ.get(KEYED[name], "").strip()) for name in names if name in KEYED}
