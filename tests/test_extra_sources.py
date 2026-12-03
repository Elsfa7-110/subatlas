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
