"""Active enrichment: DNS records, HTTP fingerprint and TLS certificate data."""

from __future__ import annotations

import contextlib
import html as html_mod
import ipaddress
import re
import socket
import ssl
import tempfile
import threading
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import dns.exception
import dns.resolver
import httpx

from .config import DNS_WORKERS, ENRICH_DEADLINE, HTTP_TIMEOUT, HTTP_WORKERS, USER_AGENT

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
CHARSET_RE = re.compile(r"charset=([\w-]+)", re.I)
META_RE = re.compile(r'<meta[^>]+(?:name|property)=["\'](?:description|og:site_name)["\'][^>]*>', re.I)
SPACE_RE = re.compile(r"\s+")

# Header -> technology / CDN fingerprints.
HEADER_TECH = {
    "x-powered-by": None,
    "x-generator": None,
    "x-drupal-cache": "Drupal",
    "x-drupal-dynamic-cache": "Drupal",
    "x-shopify-stage": "Shopify",
    "x-magento-cache-debug": "Magento",
    "x-aspnet-version": "ASP.NET",
    "x-aspnetmvc-version": "ASP.NET MVC",
    "x-litespeed-cache": "LiteSpeed",
    "x-turbo-charged-by": "LiteSpeed",
    "x-nextjs-cache": "Next.js",
    "x-nuxt": "Nuxt",
    "x-vercel-id": "Vercel",
    "x-railway-edge": "Railway",
    "x-render-origin-server": "Render",
    "cf-ray": "Cloudflare",
    "x-amz-cf-id": "CloudFront",
    "x-akamai-transformed": "Akamai",
    "x-akamai-request-id": "Akamai",
    "x-served-by": "Fastly",
    "x-fastly-request-id": "Fastly",
    "x-azure-ref": "Azure Front Door",
    "x-msedge-ref": "Azure Front Door",
    "x-github-request-id": "GitHub Pages",
    "x-sucuri-id": "Sucuri",
    "x-iinfo": "Imperva",
    "x-cdn": None,
}

CDN_HEADERS = {
    "cf-ray": "Cloudflare",
    "x-amz-cf-id": "CloudFront",
    "x-akamai-request-id": "Akamai",
    "x-akamai-transformed": "Akamai",
    "x-served-by": "Fastly",
    "x-fastly-request-id": "Fastly",
    "x-azure-ref": "Azure Front Door",
    "x-msedge-ref": "Azure Front Door",
    "x-vercel-id": "Vercel",
    "x-sucuri-id": "Sucuri",
    "x-iinfo": "Imperva",
    "x-cache": None,
}

CDN_CNAME = {
    "cloudflare.net": "Cloudflare",
    "cloudflare.com": "Cloudflare",
    "edgekey.net": "Akamai",
    "edgesuite.net": "Akamai",
    "akamaiedge.net": "Akamai",
    "akamaitechnologies.com": "Akamai",
    "cloudfront.net": "CloudFront",
    "fastly.net": "Fastly",
    "fastlylb.net": "Fastly",
    "azureedge.net": "Azure",
    "trafficmanager.net": "Azure",
    "googlehosted.com": "Google",
    "ghs.google.com": "Google",
    "github.io": "GitHub Pages",
    "vercel-dns.com": "Vercel",
    "netlify.app": "Netlify",
    "herokudns.com": "Heroku",
    "myshopify.com": "Shopify",
    "wpengine.com": "WP Engine",
}

HTML_TECH = [
    ("wp-content", "WordPress"),
    ("wp-includes", "WordPress"),
    ("__NEXT_DATA__", "Next.js"),
    ("/_nuxt/", "Nuxt"),
    ("data-reactroot", "React"),
    ("ng-version", "Angular"),
    ("cdn.shopify.com", "Shopify"),
    ("static.squarespace.com", "Squarespace"),
    ("static.wixstatic.com", "Wix"),
    ("drupal-settings-json", "Drupal"),
    ("csrf-token", "Ruby on Rails"),
    ("__VIEWSTATE", "ASP.NET"),
    ("laravel", "Laravel"),
    ("gatsby", "Gatsby"),
    ("astro-island", "Astro"),
]

_tls = threading.local()


def _resolver() -> dns.resolver.Resolver:
    resolver = getattr(_tls, "resolver", None)
    if resolver is None:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.lifetime = 3.0
        resolver.timeout = 2.0
        _tls.resolver = resolver
    return resolver


def _answers(host: str, rrtype: str) -> list[str]:
    try:
        answer = _resolver().resolve(host, rrtype, raise_on_no_answer=False)
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        dns.exception.DNSException,
    ):
        return []
    except Exception:  # noqa: BLE001 - resolver backend hiccups must not kill a scan
        return []
    if answer.rrset is None:
        return []
    out: list[str] = []
    for record in answer:
        value = record.to_text().strip().strip('"')
        if value and value not in out:
            out.append(value)
    return out


def resolve_host(host: str) -> dict:
    a = _answers(host, "A")
    aaaa = _answers(host, "AAAA")
    cname = _answers(host, "CNAME")
    return {"a": a, "aaaa": aaaa, "cname": cname}


def apex_records(root: str) -> dict:
    """MX / NS / TXT for the registrable root — the domain-level picture."""
    txt = [value[:180] for value in _answers(root, "TXT")[:8]]
    return {
        "mx": _answers(root, "MX")[:10],
        "ns": _answers(root, "NS")[:10],
        "txt": txt,
    }


def _clean_title(raw: str) -> str:
    text = SPACE_RE.sub(" ", raw).strip()
    return html_mod.unescape(text)[:180]


def decode_body(content: bytes, content_type: str) -> str:
    match = CHARSET_RE.search(content_type or "")
    for encoding in ([match.group(1)] if match else []) + ["utf-8", "latin-1"]:
        try:
            return content.decode(encoding, errors="replace")
        except (LookupError, UnicodeDecodeError):
            continue
    return content.decode("utf-8", errors="replace")


def detect_tech(headers: dict[str, str], body: str) -> list[str]:
    found: list[str] = []
    for header, label in HEADER_TECH.items():
        value = headers.get(header)
        if not value:
            continue
        if header == "x-powered-by":
            label = f"Powered by {value.split(',')[0].strip()[:40]}"
        elif header == "x-generator":
            label = value.split(',')[0].strip()[:40]
        if label and label not in found:
            found.append(label)
    lowered = body[:200_000].lower()
    for needle, label in HTML_TECH:
        if needle.lower() in lowered and label not in found:
            found.append(label)
    return found[:8]


def detect_cdn(headers: dict[str, str], cname: Iterable[str]) -> str | None:
    for header, label in CDN_HEADERS.items():
        if header in headers and label:
            return label
    if "cf-cache-status" in headers:
        return "Cloudflare"
    for cname_value in cname:
        lowered = cname_value.lower().rstrip(".")
        for suffix, label in CDN_CNAME.items():
            if lowered.endswith(suffix):
                return label
    return None


def _parse_cert(cert: dict) -> tuple[str | None, float | None]:
    issuer_bits = [
        dict(part).get("organizationName") or dict(part).get("commonName")
        for part in cert.get("issuer", ())
        if part
    ]
    issuer = next((bit for bit in issuer_bits if bit), None)
    expires = None
    not_after = cert.get("notAfter")
    if not_after:
        try:
            expires = parsedate_to_datetime(not_after).timestamp()
        except (TypeError, ValueError):
            try:
                expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).timestamp()
            except ValueError:
                expires = None
    return issuer, expires


def tls_info(host: str, timeout: float = 6.0) -> dict:
    """Fetch certificate issuer/expiry, tolerating invalid or self-signed certs."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock, context.wrap_socket(
            sock, server_hostname=host
        ) as tls_sock:
            cert = tls_sock.getpeercert()
        issuer, expires = _parse_cert(cert)
        return {"tls_issuer": issuer, "tls_expires": expires, "tls_valid": True}
    except (ssl.SSLError, ssl.CertificateError, OSError, ValueError):
        pass

    # Fall back to an unverified handshake so expired/self-signed certs still yield metadata.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock, context.wrap_socket(
            sock, server_hostname=host
        ) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
        if not der:
            return {}
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=True) as handle:
            handle.write(pem)
            handle.flush()
            cert = ssl._ssl._test_decode_cert(handle.name)  # noqa: SLF001 - stdlib has no public PEM decoder
        issuer, expires = _parse_cert(cert)
        return {"tls_issuer": issuer, "tls_expires": expires, "tls_valid": False}
    except Exception:  # noqa: BLE001 - TLS is best effort
        return {}


def probe_http(host: str, client: httpx.Client | None = None) -> dict:
    """Try HTTPS then HTTP; return status, final URL, title, server, tech and CDN."""
    owns_client = client is None
    client = client or httpx.Client(
        follow_redirects=True,
        timeout=HTTP_TIMEOUT,
        verify=False,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
    )
    try:
        last_error = None
        for scheme in ("https", "http"):
            url = f"{scheme}://{host}/"
            try:
                response = client.get(url)
            except (httpx.HTTPError, OSError) as exc:
                last_error = exc
                continue
            headers = {k.lower(): v for k, v in response.headers.items()}
            body = ""
            content_type = headers.get("content-type", "")
            if "text/html" in content_type or not content_type:
                body = decode_body(response.content[:300_000], content_type)
            title = None
            match = TITLE_RE.search(body)
            if match:
                title = _clean_title(match.group(1)) or None
            return {
                "http_live": True,
                "status_code": response.status_code,
                "final_url": str(response.url)[:300],
                "title": title,
                "server": (headers.get("server") or "")[:80] or None,
                "tech": detect_tech(headers, body),
                "cdn": detect_cdn(headers, []),
            }
        if last_error is not None:
            return {
                "http_live": False,
                "status_code": None,
                "final_url": None,
                "title": None,
                "server": None,
                "tech": [],
                "cdn": None,
            }
        return {"http_live": False}
    finally:
        if owns_client:
            client.close()


def _is_private_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
    )


def enrich_host(host: str, client: httpx.Client) -> dict:
    dns_data = resolve_host(host)
    row: dict = {
        "host": host,
        "a": ", ".join(dns_data["a"][:4]) or None,
        "aaaa": ", ".join(dns_data["aaaa"][:2]) or None,
        "cname": ", ".join(dns_data["cname"][:2]) or None,
        "resolved": bool(dns_data["a"] or dns_data["aaaa"] or dns_data["cname"]),
    }
    if not row["resolved"]:
        row.update({"http_live": False})
        return row
    # Never probe internal address space (SSRF guard for subdomains pointing inward).
    if any(_is_private_ip(ip) for ip in dns_data["a"] + dns_data["aaaa"]):
        row.update({"http_live": False})
        return row

    http_data = probe_http(host, client)
    row.update(http_data)
    row["cdn"] = http_data.get("cdn") or detect_cdn({}, dns_data["cname"])
    if http_data.get("http_live") and (http_data.get("final_url") or "").startswith("https"):
        row.update(tls_info(host))
    return row


def enrich_many(
    hosts: list[str],
    on_progress: Callable[[int, int], None] | None = None,
    deadline: float | None = None,
) -> list[dict]:
    """Resolve and probe hosts concurrently, respecting an optional wall-clock deadline."""
    if not hosts:
        return []
    budget = deadline or (time.monotonic() + ENRICH_DEADLINE)
    total = len(hosts)
    results: list[dict] = []
    done = 0
    limits = httpx.Limits(max_connections=HTTP_WORKERS * 2, max_keepalive_connections=HTTP_WORKERS)
    with httpx.Client(
        follow_redirects=True,
        timeout=HTTP_TIMEOUT,
        verify=False,
        limits=limits,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
    ) as client, ThreadPoolExecutor(max_workers=max(DNS_WORKERS, HTTP_WORKERS)) as pool:
        futures = {pool.submit(enrich_host, host, client): host for host in hosts}
        try:
            for future in as_completed(futures, timeout=max(1.0, budget - time.monotonic())):
                with contextlib.suppress(Exception):
                    results.append(future.result())
                done += 1
                if on_progress:
                    on_progress(done, total)
                if time.monotonic() > budget:
                    break
        except Exception:  # noqa: BLE001 - TimeoutError from as_completed
            pass
        finally:
            for future in futures:
                future.cancel()
    return results
