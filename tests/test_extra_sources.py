import json

import pytest

from subatlas import extra_sources as xs
from subatlas import sources
from subatlas.vendor import sefofinder_core as sf


def _body(payload) -> bytes:
    return json.dumps(payload).encode()


def test_crawl_keeps_only_in_scope_hosts(monkeypatch):
    page = b"""<html><body>
        <a href="https://www.example.com/">home</a>
        <a href="/relative/path">relative</a>
        <img src="https://api.example.com/logo.png">
        <a href="https://cdn.other.net/app.js">external</a>
        <a href="mailto:security@example.com">mail</a>
        <a href="https://example.com.evil.net/x">lookalike</a>
    </body></html>"""
    monkeypatch.setattr(xs.sf, "_fetch", lambda *args, **kwargs: page)
    assert xs.query_crawl("example.com") == {"www.example.com", "api.example.com", "example.com"}


def test_crawl_falls_back_to_http(monkeypatch):
    calls = []

    def fake_fetch(url, *args, **kwargs):
        calls.append(url)
        if url.startswith("https://"):
            raise sf.SourceError("handshake failed")
        return b'<a href="http://www.example.com/">x</a>'

    monkeypatch.setattr(xs.sf, "_fetch", fake_fetch)
    assert xs.query_crawl("example.com") == {"www.example.com"}
    assert calls == ["https://example.com/", "http://example.com/"]


def test_crawl_reports_unreachable_root(monkeypatch):
    monkeypatch.setattr(xs.sf, "_fetch", lambda *args, **kwargs: (_ for _ in ()).throw(sf.SourceError("refused")))
    with pytest.raises(sf.SourceError, match="did not respond"):
        xs.query_crawl("example.com")


def test_otx_paginates(monkeypatch):
    monkeypatch.setenv("OTX_API_KEY", "test-key")
    pages = {
        1: {"passive_dns": [{"hostname": "a.example.com"}], "has_next": True},
        2: {"passive_dns": [{"hostname": "b.example.com"}, {"hostname": "a.example.com"}], "has_next": False},
    }

    def fake_fetch(url, timeout, *, deadline=None, headers=None, data=None):
        assert headers["X-OTX-API-KEY"] == "test-key"
        return _body(pages[int(url.rsplit("page=", 1)[1])])

    monkeypatch.setattr(xs.sf, "_fetch", fake_fetch)
    assert xs.query_otx("example.com") == {"a.example.com", "b.example.com"}


def test_chaos_expands_labels(monkeypatch):
    monkeypatch.setenv("CHAOS_API_KEY", "test-key")
    payload = {"subdomains": ["www", "dev.staging", "www.example.com"]}
    monkeypatch.setattr(xs.sf, "_fetch", lambda *args, **kwargs: _body(payload))
    assert xs.query_chaos("example.com") == {"www.example.com", "dev.staging.example.com"}


def test_virustotal_follows_cursor(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "test-key")

    def fake_fetch(url, timeout, *, deadline=None, headers=None, data=None):
        assert headers["x-apikey"] == "test-key"
        if "cursor" in url:
            return _body({"data": [{"id": "b.example.com"}]})
        return _body({"data": [{"id": "a.example.com"}], "links": {"next": "https://vt.example/next?cursor=abc"}})

    monkeypatch.setattr(xs.sf, "_fetch", fake_fetch)
    assert xs.query_virustotal("example.com") == {"a.example.com", "b.example.com"}


def test_shodan_reads_both_shapes(monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "test-key")
    payload = {"subdomains": ["www"], "data": [{"subdomain": "api.example.com"}]}
    monkeypatch.setattr(xs.sf, "_fetch", lambda *args, **kwargs: _body(payload))
    assert xs.query_shodan("example.com") == {"www.example.com", "api.example.com"}


def test_keyed_sources_need_a_key(monkeypatch):
    for name, env in xs.KEYED.items():
        monkeypatch.delenv(env, raising=False)
        with pytest.raises(sf.SourceError, match="not set"):
            xs.EXTRA_SOURCES[name]("example.com")


def test_default_sources_follow_configured_keys(monkeypatch):
    for env in xs.KEYED.values():
        monkeypatch.delenv(env, raising=False)
    keyless = sources.default_sources()
    assert "crawl" in keyless
    assert not set(xs.KEYED) & set(keyless)

    monkeypatch.setenv("CHAOS_API_KEY", "test-key")
    assert "chaos" in sources.default_sources()

    catalog = {item["id"]: item for item in sources.source_catalog()}
    assert catalog["chaos"]["active"] is True
    assert catalog["chaos"]["keyed"] is True
    assert catalog["otx"]["active"] is False
    assert catalog["crawl"]["keyed"] is False


def test_ctlogs_paginates_and_reads_matches(monkeypatch):
    pages = {
        "": {"rows": [{"match": "a.example.com", "matches": ["a.example.com", "b.example.com"]}],
             "has_next": True, "next_cursor": "c1"},
        "c1": {"rows": [{"match": "c.example.com", "matches": ["c.example.com"]}], "has_next": False},
    }

    def fake_fetch(url, timeout, *, deadline=None, headers=None, data=None):
        cursor = "c1" if "cursor=c1" in url else ""
        return _body(pages[cursor])

    monkeypatch.setattr(xs.sf, "_fetch", fake_fetch)
    assert xs.query_ctlogs("example.com") == {"a.example.com", "b.example.com", "c.example.com"}


def test_dnsrift_reads_subdomains(monkeypatch):
    payload = {"target_domain": "example.com", "count": 2, "subdomains": ["www.example.com", "api.example.com"]}
    monkeypatch.setattr(xs.sf, "_fetch", lambda *args, **kwargs: _body(payload))
    assert xs.query_dnsrift("example.com") == {"www.example.com", "api.example.com"}


def test_fullhunt_reads_hosts(monkeypatch):
    monkeypatch.setenv("FULLHUNT_API_KEY", "test-key")

    def fake_fetch(url, timeout, *, deadline=None, headers=None, data=None):
        assert headers["X-API-KEY"] == "test-key"
        return _body({"hosts": ["www.example.com", "dev.example.com"], "success": True})

    monkeypatch.setattr(xs.sf, "_fetch", fake_fetch)
    assert xs.query_fullhunt("example.com") == {"www.example.com", "dev.example.com"}


def test_binaryedge_reads_events(monkeypatch):
    monkeypatch.setenv("BINARYEDGE_API_KEY", "test-key")
    monkeypatch.setattr(xs.sf, "_fetch", lambda *args, **kwargs: _body({"events": ["a.example.com"]}))
    assert xs.query_binaryedge("example.com") == {"a.example.com"}


def test_leakix_reads_array_and_labels(monkeypatch):
    monkeypatch.setenv("LEAKIX_API_KEY", "test-key")
    payload = [{"subdomain": "a.example.com"}, {"subdomain": "b"}, {"host": "c.example.com"}]
    monkeypatch.setattr(xs.sf, "_fetch", lambda *args, **kwargs: _body(payload))
    assert xs.query_leakix("example.com") == {"a.example.com", "b.example.com", "c.example.com"}


def test_netlas_reads_items(monkeypatch):
    monkeypatch.setenv("NETLAS_API_KEY", "test-key")
    payload = {"items": [{"data": {"domain": "a.example.com"}}, {"domain": "b.example.com"}]}
    monkeypatch.setattr(xs.sf, "_fetch", lambda *args, **kwargs: _body(payload))
    assert xs.query_netlas("example.com") == {"a.example.com", "b.example.com"}


def test_internetdb_collects_hostnames_across_apex_ips(monkeypatch):
    monkeypatch.setattr(xs, "_resolve_ips", lambda host: ["192.0.2.1"] if host == "example.com" else ["192.0.2.2"])

    def fake_fetch(url, timeout, *, deadline=None, headers=None, data=None):
        if url.endswith("192.0.2.1"):
            return _body({"hostnames": ["a.example.com", "other.org"]})
        return _body({"hostnames": ["b.example.com"]})

    monkeypatch.setattr(xs.sf, "_fetch", fake_fetch)
    assert xs.query_internetdb("example.com") == {"a.example.com", "b.example.com"}


def test_c99_reads_subdomains(monkeypatch):
    monkeypatch.setenv("C99_API_KEY", "test-key")
    payload = {"success": True, "subdomains": ["a.example.com", "b"]}
    monkeypatch.setattr(xs.sf, "_fetch", lambda *args, **kwargs: _body(payload))
    assert xs.query_c99("example.com") == {"a.example.com", "b.example.com"}


def test_c99_rejects_error_payload(monkeypatch):
    monkeypatch.setenv("C99_API_KEY", "test-key")
    monkeypatch.setattr(xs.sf, "_fetch", lambda *args, **kwargs: b"API key does not exist.")
    try:
        xs.query_c99("example.com")
    except xs.sf.SourceError as exc:
        assert "API key" in str(exc)
    else:
        raise AssertionError("expected SourceError")


def test_hunterhow_reads_data_list(monkeypatch):
    monkeypatch.setenv("HUNTERHOW_API_KEY", "test-key")
    payload = {"code": 200, "data": {"list": [{"domain": "a.example.com"}, {"domain": "b.example.com"}], "total": 2}}
    monkeypatch.setattr(xs.sf, "_fetch", lambda *args, **kwargs: _body(payload))
    assert xs.query_hunterhow("example.com") == {"a.example.com", "b.example.com"}
