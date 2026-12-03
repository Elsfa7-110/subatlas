"""Core of SefoFinder: passive subdomain discovery from public datasets.

Every query function has the signature::

    query_<source>(root: str, timeout: float, deadline: float | None = None) -> set[str]

``timeout`` is the budget for the whole source query (including retries) and
``deadline`` is an optional absolute ``time.monotonic()`` deadline.  Failures
are reported by raising :class:`SourceError` so the caller can isolate them
per source.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

__all__ = [
    "DEFAULT_SOURCES",
    "SOURCE_INFO",
    "SOURCES",
    "SourceError",
    "SourceInfo",
    "enumerate_subdomains",
    "in_scope",
    "normalize_domain",
]

USER_AGENT = "SefoFinder/1.3 (+passive-subdomain-enumeration; Elsfa7-110)"
MAX_BODY_BYTES = 16 * 1024 * 1024
MAX_ATTEMPTS = 3  # initial try + 2 retries
RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524})
ERROR_SNIPPET_BYTES = 300
MAX_PAGES = 10

LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
TOKEN_SPLIT_RE = re.compile(r"[\s,;]+")
_CC_INDEX_CACHE: dict[str, list[str]] = {}


class SourceError(RuntimeError):
    """A passive source could not be queried."""


@dataclass(frozen=True)
class SourceInfo:
    name: str
    description: str
    auth: str = "No API key"


SOURCE_INFO = {
    "crtsh": SourceInfo("crt.sh", "Certificate Transparency logs"),
    "hackertarget": SourceInfo("HackerTarget", "Passive DNS / host search"),
    "certspotter": SourceInfo("Cert Spotter", "Certificate Transparency API", "Optional CERTSPOTTER_API_KEY"),
    "urlscan": SourceInfo("urlscan.io", "Public web-scan index"),
    "wayback": SourceInfo("Wayback Machine", "Internet Archive URL index"),
    "arquivo": SourceInfo("Arquivo.pt", "Web archive URL index (Wayback fallback)"),
    "rapiddns": SourceInfo("RapidDNS", "Passive DNS aggregation"),
    "mnemonic": SourceInfo("Mnemonic PassiveDNS", "Passive DNS telemetry"),
    "commoncrawl": SourceInfo("Common Crawl", "Open web-crawl URL index"),
    "subdomaincenter": SourceInfo("subdomain.center", "Community passive-DNS aggregator"),
    "anubis": SourceInfo("AnubisDB", "Historical passive DNS resolutions"),
    "dnsdumpster": SourceInfo("DNSDumpster", "Google-powered passive DNS (50 rows free)"),
    "hudsonrock": SourceInfo("Hudson Rock", "Hostnames leaked in infostealer logs"),
    "crtname": SourceInfo("crt.name", "Certificate Transparency search"),
    "scanmalware": SourceInfo("scanmalware.com", "CT-derived DNS record index"),
}


# ---------------------------------------------------------------------------
# Normalisation and scope helpers
# ---------------------------------------------------------------------------


def normalize_domain(value: str) -> str:
    """Return a lowercase ASCII root domain or raise ``ValueError``."""
    if not isinstance(value, str):
        raise ValueError(f"Invalid domain: {value!r}")
    value = value.strip().lower()
    if not value:
        raise ValueError("Invalid domain: empty value")
    if value.startswith("//"):
        value = "http:" + value
    if "://" in value:
        value = urllib.parse.urlsplit(value).hostname or ""
    value = value.rstrip(".")
    while value.startswith("*."):
        value = value[2:]
    if not value:
        raise ValueError("Invalid domain: empty value")
    if any(char in value for char in "/@?# \t\r\n"):
        raise ValueError(f"Invalid domain: {value!r}")
    if ":" in value:
        # Tolerate "example.com:443"; anything else with a colon is invalid.
        host, _, port = value.rpartition(":")
        if not host or not port.isdigit():
            raise ValueError(f"Invalid domain: {value!r}")
        value = host
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Invalid internationalized domain: {value!r}") from exc
    if not _valid_root_domain(value):
        raise ValueError(f"Invalid domain: {value!r}")
    return value


def in_scope(host: str, root: str) -> bool:
    """True when ``host`` is the root domain itself or a subdomain of it."""
    host = host.strip().lower().rstrip(".")
    root = root.strip().lower().rstrip(".")
    if not root or not host:
        return False
    return host == root or host.endswith("." + root)


def _valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    return all(LABEL_RE.fullmatch(label) for label in host.split("."))


def _valid_root_domain(value: str) -> bool:
    """A root domain needs at least two labels and a non-numeric TLD."""
    labels = value.split(".")
    if len(labels) < 2 or not _valid_hostname(value):
        return False
    return not labels[-1].isdigit()


def _clean_names(values: Iterable[object], root: str) -> set[str]:
    """Normalise raw source output and keep only in-scope hostnames."""
    found: set[str] = set()
    for value in values:
        if not isinstance(value, str) or not value:
            continue
        for raw in TOKEN_SPLIT_RE.split(value):
            host = raw.strip().strip("\"'<>()[]").lower().rstrip(".")
            if not host:
                continue
            if "://" in host:
                host = urllib.parse.urlsplit(host).hostname or ""
            elif "/" in host:
                host = host.split("/", 1)[0]
            if "@" in host:
                host = host.rsplit("@", 1)[1]
            if ":" in host:
                host = host.split(":", 1)[0]
            host = host.removeprefix("*.")
            if not host:
                continue
            try:
                host = host.encode("idna").decode("ascii")
            except UnicodeError:
                continue
            if _valid_hostname(host) and in_scope(host, root):
                found.add(host)
    return found


# ---------------------------------------------------------------------------
# HTTP plumbing
# ---------------------------------------------------------------------------


def _time_left(deadline: float | None) -> float | None:
    if deadline is None:
        return None
    return deadline - time.monotonic()


def _retry_delay(retry_after: str | None, attempt: int) -> float:
    if retry_after:
        try:
            return min(10.0, max(0.5, float(retry_after.strip())))
        except ValueError:
            pass
    return min(10.0, 0.6 * (2**attempt))


def _snippet(body: bytes) -> str:
    text = body[:ERROR_SNIPPET_BYTES].decode("utf-8", errors="replace")
    text = " ".join(text.split())
    if text.startswith("<"):
        title = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
        text = title.group(1) if title else re.sub(r"<[^>]+>", " ", text)
        text = " ".join(text.split())
    return text[:180]


def _fetch(
    url: str,
    timeout: float,
    *,
    deadline: float | None = None,
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
) -> bytes:
    """GET/POST ``url`` with bounded retries/backoff and return the response body."""
    request_headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json,text/plain,text/html,*/*",
    }
    if headers:
        request_headers.update(headers)

    last_error: SourceError | None = None
    for attempt in range(MAX_ATTEMPTS):
        remaining = _time_left(deadline)
        if remaining is not None and remaining <= 0:
            suffix = f" (last error: {last_error})" if last_error else ""
            raise SourceError(f"timed out after {timeout:g}s{suffix}")
        attempt_timeout = timeout if remaining is None else min(timeout, remaining)

        request = urllib.request.Request(url, data=data, headers=request_headers)
        try:
            with urllib.request.urlopen(request, timeout=attempt_timeout) as response:
                body = response.read(MAX_BODY_BYTES + 1)
                if len(body) > MAX_BODY_BYTES:
                    raise SourceError(f"response exceeded {MAX_BODY_BYTES // (1024 * 1024)} MB")
                if not body:
                    raise SourceError("empty response")
                return body
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = _snippet(exc.read(ERROR_SNIPPET_BYTES))
            except Exception:  # noqa: BLE001 - body is best-effort context only
                detail = ""
            message = f"HTTP {exc.code}" + (f": {detail}" if detail else "")
            last_error = SourceError(message)
            if exc.code not in RETRYABLE_STATUS or attempt == MAX_ATTEMPTS - 1:
                raise last_error from exc
            delay = _retry_delay(exc.headers.get("Retry-After") if exc.headers else None, attempt)
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            reason = getattr(exc, "reason", exc)
            last_error = SourceError(f"network error: {reason}")
            if attempt == MAX_ATTEMPTS - 1:
                raise last_error from exc
            delay = min(6.0, 0.5 * (2**attempt))

        # Never sleep past the deadline; the next iteration reports the timeout.
        left = _time_left(deadline)
        time.sleep(delay if left is None else max(0.0, min(delay, left)))

    raise last_error or SourceError("request failed")


def _fetch_json(
    url: str,
    timeout: float,
    *,
    deadline: float | None = None,
    headers: dict[str, str] | None = None,
):
    body = _fetch(url, timeout, deadline=deadline, headers=headers)
    try:
        return json.loads(body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise SourceError(f"invalid JSON response: {_snippet(body)!r}") from exc


def _certspotter_headers() -> dict[str, str] | None:
    # Optional: an API key only raises Cert Spotter's rate limit, it is never required.
    key = (os.environ.get("CERTSPOTTER_API_KEY") or "").strip()
    return {"Authorization": f"Bearer {key}"} if key else None


# ---------------------------------------------------------------------------
# Passive sources
# ---------------------------------------------------------------------------


def query_crtsh(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    # crt.sh expects a SQL LIKE pattern: "%.example.com". urlencode turns the
    # percent sign into %25, so the pattern must not be pre-encoded.
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": f"%.{root}", "output": "json"})
    data = _fetch_json(url, timeout, deadline=deadline)
    if not isinstance(data, list):
        raise SourceError("unexpected crt.sh response (expected a JSON array)")
    names: list[str] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        names.append(row.get("name_value", ""))
        names.append(row.get("common_name", ""))
    return _clean_names(names, root)


def query_hackertarget(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    url = "https://api.hackertarget.com/hostsearch/?" + urllib.parse.urlencode({"q": root})
    text = _fetch(url, timeout, deadline=deadline).decode("utf-8", errors="replace").strip()
    if not text:
        raise SourceError("empty response")
    first_line = text.splitlines()[0].strip()
    lowered = text.lower()
    if lowered.startswith("error") or "api count exceeded" in lowered:
        raise SourceError(first_line[:180])
    names = [line.split(",", 1)[0].strip() for line in text.splitlines() if line.strip()]
    return _clean_names(names, root)


def query_certspotter(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    headers = _certspotter_headers()
    names: list[str] = []
    after: str | None = None
    for _page in range(MAX_PAGES):
        params = {"domain": root, "include_subdomains": "true", "expand": "dns_names"}
        if after:
            params["after"] = after
        url = "https://api.certspotter.com/v1/issuances?" + urllib.parse.urlencode(params)
        data = _fetch_json(url, timeout, deadline=deadline, headers=headers)
        if not isinstance(data, list):
            raise SourceError("unexpected Cert Spotter response (expected a JSON array)")
        if not data:
            break
        for row in data:
            if not isinstance(row, dict):
                continue
            dns_names = row.get("dns_names") or []
            if isinstance(dns_names, list):
                names.extend(name for name in dns_names if isinstance(name, str))
        last = data[-1]
        last_id = last.get("id") if isinstance(last, dict) else None
        if len(data) < 100 or not last_id:
            break
        after = str(last_id)
        left = _time_left(deadline)
        if left is not None and left <= 0:
            break
    return _clean_names(names, root)


def query_urlscan(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    params = urllib.parse.urlencode({"q": f"domain:{root}", "size": "1000"})
    data = _fetch_json("https://urlscan.io/api/v1/search/?" + params, timeout, deadline=deadline)
    if not isinstance(data, dict):
        raise SourceError("unexpected urlscan response (expected a JSON object)")
    names: list[str] = []
    for row in data.get("results") or []:
        if not isinstance(row, dict):
            continue
        canonical = row.get("canonical")
        blocks = [row.get("page"), row.get("task")]
        if isinstance(canonical, dict):
            blocks.extend([canonical.get("page"), canonical.get("task")])
        for block in blocks:
            if not isinstance(block, dict):
                continue
            names.append(block.get("domain", ""))
            url = block.get("url", "")
            if isinstance(url, str) and url:
                names.append(urllib.parse.urlsplit(url).hostname or "")
    return _clean_names(names, root)


def query_wayback(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    params = urllib.parse.urlencode(
        {
            "url": f"*.{root}/*",
            "output": "json",
            "fl": "original",
            "collapse": "urlkey",
            "filter": "statuscode:200",
            "limit": "100000",
        }
    )
    body = _fetch("https://web.archive.org/cdx/search/cdx?" + params, timeout, deadline=deadline)
    text = body.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if stripped.startswith("<"):
        raise SourceError("Wayback CDX returned an HTML error page")
    names: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("["):
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, list) and row and isinstance(row[0], str):
            names.append(urllib.parse.urlsplit(row[0]).hostname or "")
    return _clean_names(names, root)


RAPIDDNS_ROW_RE = re.compile(r"<tr>\s*<th[^>]*>[^<]*</th>\s*<td>\s*(.*?)\s*</td>", re.IGNORECASE | re.DOTALL)
TAG_RE = re.compile(r"<[^>]+>")
BLOCK_PAGE_MARKERS = (
    "just a moment",
    "attention required",
    "cf-browser-verification",
    "access denied",
    "enable javascript and cookies",
)


def query_rapiddns(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    names: list[str] = []
    for page in range(1, MAX_PAGES + 1):
        url = f"https://rapiddns.io/subdomain/{urllib.parse.quote(root)}?" + urllib.parse.urlencode(
            {"full": "1", "page": page}
        )
        text = _fetch(url, timeout, deadline=deadline).decode("utf-8", errors="replace")
        if any(marker in text[:4000].lower() for marker in BLOCK_PAGE_MARKERS):
            raise SourceError("RapidDNS returned a bot-protection page")
        rows = RAPIDDNS_ROW_RE.findall(text)
        names.extend(TAG_RE.sub("", row).strip() for row in rows)
        if len(rows) < 100:
            break
        left = _time_left(deadline)
        if left is not None and left <= 0:
            break
    return _clean_names(names, root)


def query_mnemonic(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    names: list[str] = []
    offset = 0
    page_size = 1000
    for _page in range(MAX_PAGES):
        params = urllib.parse.urlencode({"limit": page_size, "offset": offset})
        url = f"https://api.mnemonic.no/pdns/v3/{urllib.parse.quote(root)}?{params}"
        data = _fetch_json(url, timeout, deadline=deadline)
        if not isinstance(data, dict):
            raise SourceError("unexpected Mnemonic response (expected a JSON object)")
        code = str(data.get("responseCode", "200"))
        if code != "200":
            messages = data.get("messages") or []
            detail = messages[0].get("message") if messages and isinstance(messages[0], dict) else None
            raise SourceError(detail or f"Mnemonic status {code}")
        rows = data.get("data") or []
        if not isinstance(rows, list):
            raise SourceError("unexpected Mnemonic response (missing data list)")
        for row in rows:
            if not isinstance(row, dict):
                continue
            names.append(row.get("query", ""))
            names.append(row.get("rrname", ""))
        offset += len(rows)
        total = data.get("count")
        if not rows or not isinstance(total, int) or offset >= total:
            break
        left = _time_left(deadline)
        if left is not None and left <= 0:
            break
    return _clean_names(names, root)


def _commoncrawl_indexes(timeout: float, deadline: float | None = None) -> list[str]:
    """Return CDX API endpoints, newest crawl first."""
    cached = _CC_INDEX_CACHE.get("urls")
    if cached:
        return cached  # type: ignore[return-value]
    data = _fetch_json("https://index.commoncrawl.org/collinfo.json", timeout, deadline=deadline)
    if not isinstance(data, list):
        raise SourceError("unexpected Common Crawl response (expected a JSON array)")
    urls: list[str] = []
    for entry in data:
        if isinstance(entry, dict):
            api = entry.get("cdx-api")
            if isinstance(api, str) and api.startswith("https://"):
                urls.append(api)
    if not urls:
        raise SourceError("Common Crawl advertised no CDX index")
    _CC_INDEX_CACHE["urls"] = urls
    return urls


def query_commoncrawl(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    names: list[str] = []
    last_error: SourceError | None = None
    for api in _commoncrawl_indexes(timeout, deadline)[:3]:
        params = urllib.parse.urlencode(
            {"url": f"*.{root}", "output": "json", "fl": "url", "collapse": "urlkey", "limit": 5000}
        )
        try:
            body = _fetch(f"{api}?{params}", timeout, deadline=deadline)
        except SourceError as exc:
            message = str(exc).lower()
            if "empty response" in message or "no captures" in message:
                return _clean_names(names, root)  # crawl has no data for this domain
            last_error = exc
            continue
        text = body.decode("utf-8", errors="replace")
        if text.lstrip().startswith("<"):
            last_error = SourceError("Common Crawl index returned an HTML error page")
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = row.get("url") if isinstance(row, dict) else None
            if isinstance(url, str):
                names.append(url)
        found = _clean_names(names, root)
        if found:
            return found
    if last_error is not None and not names:
        raise last_error
    return _clean_names(names, root)


def query_subdomaincenter(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    url = "https://api.subdomain.center/?" + urllib.parse.urlencode({"domain": root})
    data = _fetch_json(url, timeout, deadline=deadline)
    if not isinstance(data, list):
        raise SourceError(data.get("error") if isinstance(data, dict) else "unexpected response")
    return _clean_names((item for item in data if isinstance(item, str)), root)


def query_arquivo(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    names: list[str] = []
    page_size = 5000
    for page in range(2):
        params = urllib.parse.urlencode(
            {
                "url": f"*.{root}/*",
                "output": "json",
                "fl": "url",
                "limit": page_size,
                "offset": page * page_size,
            }
        )
        body = _fetch("https://arquivo.pt/wayback/cdx?" + params, timeout, deadline=deadline)
        text = body.decode("utf-8", errors="replace")
        if text.lstrip().startswith("<"):
            raise SourceError("Arquivo.pt returned an HTML error page")
        rows = 0
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            rows += 1
            url = row.get("url") if isinstance(row, dict) else None
            if isinstance(url, str):
                names.append(url)
        if rows < page_size:
            break
        left = _time_left(deadline)
        if left is not None and left <= 0:
            break
    return _clean_names(names, root)


DNSDUMPSTER_ROW_RE = re.compile(r"<tr>\s*<td>\s*([^<\s]{3,253})\s*</td>", re.IGNORECASE)
DNSDUMPSTER_LIMIT_MARKERS = (
    "too many requests",
    "rate limit",
    "captcha",
    "exceeded",
    "please wait",
)


def query_anubis(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    url = f"https://anubisdb.com/anubis/subdomains/{urllib.parse.quote(root)}"
    data = _fetch_json(url, timeout, deadline=deadline)
    if isinstance(data, dict):
        data = data.get("subdomains") or data.get("results") or []
    if not isinstance(data, list):
        raise SourceError("unexpected AnubisDB response (expected a JSON array)")
    return _clean_names((item for item in data if isinstance(item, str)), root)


def query_dnsdumpster(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    body = _fetch(
        "https://dnsdumpster.com/htmld/",
        timeout,
        deadline=deadline,
        headers={
            "HX-Request": "true",
            "Content-Type": "application/x-www-form-urlencoded",
            "Referer": "https://dnsdumpster.com/",
        },
        data=urllib.parse.urlencode({"target": root}).encode(),
    )
    text = body.decode("utf-8", errors="replace")
    names = DNSDUMPSTER_ROW_RE.findall(text)
    if not names:
        lowered = text.lower()
        if any(marker in lowered for marker in DNSDUMPSTER_LIMIT_MARKERS):
            raise SourceError("DNSDumpster throttled or requires a captcha")
        title = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
        if title:
            raise SourceError(f"DNSDumpster returned an error page: {title.group(1).strip()[:120]}")
    return _clean_names(names, root)


def query_crtname(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    url = "https://crt.name/v1/search?" + urllib.parse.urlencode({"apex": root})
    text = _fetch(url, timeout, deadline=deadline).decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if stripped.startswith("<"):
        raise SourceError("crt.name returned an HTML page instead of hostnames")
    names: list[str] = []
    if stripped.startswith(("[", "{")):
        # The endpoint answers text/plain for browsers and JSON for API clients.
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise SourceError("invalid JSON from crt.name") from exc
        if isinstance(data, dict):
            data = data.get("subdomains") or data.get("results") or []
        if not isinstance(data, list):
            raise SourceError("unexpected crt.name response (expected a list)")
        for row in data:
            if isinstance(row, dict):
                names.append(str(row.get("sub") or row.get("name") or ""))
            elif isinstance(row, str):
                names.append(row)
    else:
        names = text.splitlines()
    return _clean_names(names, root)


def query_scanmalware(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    url = f"https://scanmalware.com/api/v1/ct/dns/{urllib.parse.quote(root)}"
    data = _fetch_json(url, timeout, deadline=deadline)
    if not isinstance(data, dict):
        raise SourceError("unexpected scanmalware response (expected a JSON object)")
    names: list[str] = []
    for row in data.get("dns_records") or []:
        if isinstance(row, dict) and isinstance(row.get("domain"), str):
            names.append(row["domain"])
    for bucket in ("subdomains", "subdomains_unresolved"):
        for item in data.get(bucket) or []:
            if isinstance(item, str):
                names.append(item)
    found = _clean_names(names, root)
    if not found:
        # The API sheds load with a populated "error" and empty result sets;
        # partial answers still carry usable rows, so only complain when empty.
        error = data.get("error")
        if isinstance(error, str) and error.strip():
            raise SourceError(error.strip()[:200])
    return found


def query_hudsonrock(root: str, timeout: float = 20.0, deadline: float | None = None) -> set[str]:
    url = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?" + urllib.parse.urlencode(
        {"domain": root}
    )
    data = _fetch_json(url, timeout, deadline=deadline)
    if not isinstance(data, dict):
        raise SourceError("unexpected Hudson Rock response (expected a JSON object)")
    block = data.get("data")
    if not isinstance(block, dict):
        return set()
    urls: list[str] = []
    for bucket in ("all_urls", "employees_urls", "clients_urls"):
        rows = block.get(bucket)
        if not isinstance(rows, list):
            continue
        for row in rows:
            url_value = row.get("url") if isinstance(row, dict) else row
            if isinstance(url_value, str) and url_value:
                urls.append(url_value)
    return _clean_names(urls, root)


SOURCES: dict[str, Callable[[str, float, float | None], set[str]]] = {
    "crtsh": query_crtsh,
    "hackertarget": query_hackertarget,
    "certspotter": query_certspotter,
    "urlscan": query_urlscan,
    "wayback": query_wayback,
    "arquivo": query_arquivo,
    "rapiddns": query_rapiddns,
    "mnemonic": query_mnemonic,
    "commoncrawl": query_commoncrawl,
    "subdomaincenter": query_subdomaincenter,
    "anubis": query_anubis,
    "dnsdumpster": query_dnsdumpster,
    "crtname": query_crtname,
    "scanmalware": query_scanmalware,
    "hudsonrock": query_hudsonrock,
}

DEFAULT_SOURCES = list(SOURCES)

# Some upstreams answer slowly for popular domains (crt.sh often needs 30-60s
# for a cold query). Their per-source budget is a multiple of --timeout.
SOURCE_TIMEOUT_SCALE = {"crtsh": 2.0, "crtname": 2.0, "commoncrawl": 1.5}


def _run_source(name: str, root: str, timeout: float) -> set[str]:
    # The budget starts when the source actually starts running, not when the
    # batch was submitted, so queued sources are not starved by --workers.
    # Slow upstreams get a scaled budget instead of starving the rest.
    budget = timeout * SOURCE_TIMEOUT_SCALE.get(name, 1.0)
    return SOURCES[name](root, budget, time.monotonic() + budget)


def enumerate_subdomains(
    root: str,
    sources: Iterable[str],
    timeout: float = 30.0,
    workers: int = 5,
) -> tuple[list[dict], dict[str, str]]:
    """Query ``sources`` for ``root`` and return ``(findings, errors)``."""
    root = normalize_domain(root)
    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")
    if isinstance(sources, str):
        sources = sources.split(",")
    selected = list(dict.fromkeys(item.strip().lower() for item in sources if isinstance(item, str) and item.strip()))
    unknown = sorted(set(selected) - set(SOURCES))
    if unknown:
        raise ValueError("Unknown source(s): " + ", ".join(unknown))
    if not selected:
        raise ValueError("Select at least one source.")

    results: dict[str, set[str]] = {}
    errors: dict[str, str] = {}
    pool_size = max(1, min(int(workers), len(selected)))
    with ThreadPoolExecutor(max_workers=pool_size) as pool:
        futures = {pool.submit(_run_source, name, root, float(timeout)): name for name in selected}
        for future in as_completed(futures):
            name = futures[future]
            try:
                results[name] = future.result()
            except Exception as exc:  # noqa: BLE001 - one source must not kill the run
                errors[name] = str(exc)[:240] or exc.__class__.__name__

    merged: dict[str, list[str]] = {}
    for source, hosts in results.items():
        for host in hosts:
            if in_scope(host, root):
                merged.setdefault(host, []).append(source)
    stamp = time.time()
    findings = [
        {"domain": host, "sources": sorted(source_names), "discovered_at": stamp}
        for host, source_names in sorted(merged.items())
    ]
    return findings, errors
