import time

import pytest

from subatlas import scanner as scanner_module
from subatlas import sources
from subatlas.scanner import Scanner, rank_host
from subatlas.store import Store


def test_normalize_and_scope():
    assert sources.normalize_domain("HTTPS://Example.COM/Path") == "example.com"
    assert sources.in_scope("a.example.com", "example.com") is True
    assert sources.in_scope("example.com.evil.net", "example.com") is False


def test_rank_host_prefers_meaningful_labels():
    ranked = sorted(
        ["0s6efmkt4qocludso728rq72c8am4hj9.example.com", "www.example.com", "api.example.com"],
        key=lambda host: rank_host(host, ["crtsh"], "example.com"),
    )
    assert ranked[0] in {"www.example.com", "api.example.com"}
    assert ranked[-1].startswith("0s6ef")


def test_collect_merges_and_isolates_errors(monkeypatch):
    def good(root, timeout=10, deadline=None):
        return {"www.example.com", "api.example.com", "evil.com"}

    def bad(root, timeout=10, deadline=None):
        raise RuntimeError("upstream down")

    monkeypatch.setitem(sources.SOURCES, "good", good)
    monkeypatch.setitem(sources.SOURCES, "bad", bad)
    events = []
    result = sources.collect("example.com", ["good", "bad"], on_event=lambda *a: events.append(a))
    assert set(result.hosts) == {"www.example.com", "api.example.com"}
    assert result.errors == {"bad": "upstream down"}
    assert result.ok == ["good"]
    assert len(events) == 2


def test_collect_rejects_unknown_sources():
    with pytest.raises(ValueError):
        sources.collect("example.com", ["not-a-source"])


def test_scanner_end_to_end(tmp_path, monkeypatch):
    def fake_collect(root, **kwargs):
        return sources.CollectResult(
            hosts={
                "www.example.com": ["crtsh", "urlscan"],
                "api.example.com": ["crtsh"],
                "dead.example.com": ["wayback"],
            },
            ok=["crtsh", "urlscan", "wayback"],
            errors={},
        )

    def fake_enrich_many(hosts, on_progress=None, deadline=None):
        if on_progress:
            on_progress(len(hosts), len(hosts))
        return [
            {
                "host": host,
                "a": "93.184.216.34",
                "resolved": True,
                "http_live": host.startswith("www"),
                "status_code": 200 if host.startswith("www") else None,
                "title": "Example" if host.startswith("www") else None,
                "server": "nginx",
                "tech": [],
                "cdn": None,
                "tls_issuer": "DigiCert",
                "tls_expires": time.time() + 86400 * 40,
                "tls_valid": True,
            }
            for host in hosts
        ]

    monkeypatch.setattr(scanner_module.sources, "collect", fake_collect)
    monkeypatch.setattr(scanner_module.enrich, "enrich_many", fake_enrich_many)
    monkeypatch.setattr(scanner_module.enrich, "apex_records", lambda root: {"ns": ["ns1.example.com."]})

    store = Store(tmp_path / "scan.db")
    scan = Scanner(store)
    snapshot = scan.scan_sync("example.com")
    scan.pool.shutdown(wait=True)

    assert snapshot["status"] == "done"
    assert snapshot["progress"]["hosts"] == 3
    assert snapshot["progress"]["enriched"] == 3

    domain = store.get_domain("example.com")
    assert domain["status"] == "ok"
    assert domain["sub_count"] == 3
    assert domain["live_count"] == 1
    assert domain["apex"]["ns"] == ["ns1.example.com."]

    rows, total = store.list_subdomains("example.com", live_only=True)
    assert total == 1
    assert rows[0]["host"] == "www.example.com"
    assert rows[0]["sources"] == ["crtsh", "urlscan"]


def test_scanner_reports_total_source_failure(tmp_path, monkeypatch):
    def dead(root, **kwargs):
        raise RuntimeError("blocked")

    monkeypatch.setattr(scanner_module.sources, "SOURCES", {"crtsh": dead})
    def failing_collect(root, **kwargs):
        raise RuntimeError("Every passive source failed")

    monkeypatch.setattr(scanner_module.sources, "collect", failing_collect)
    store = Store(tmp_path / "fail.db")
    scan = Scanner(store)
    snapshot = scan.scan_sync("example.com")
    scan.pool.shutdown(wait=True)
    assert snapshot["status"] == "error"
    assert "Every passive source failed" in snapshot["error"]


def test_truncation_keeps_meaningful_hosts(tmp_path, monkeypatch):
    hosts = {f"{index}.example.com": ["noisy"] for index in range(20)}
    hosts["www.example.com"] = ["noisy"]
    hosts["api.example.com"] = ["noisy", "second"]

    monkeypatch.setattr(
        scanner_module.sources,
        "collect",
        lambda root, **kwargs: sources.CollectResult(hosts=dict(hosts), ok=["noisy", "second"], errors={}),
    )
    monkeypatch.setattr(scanner_module.enrich, "enrich_many", lambda hosts, on_progress=None, deadline=None: [])
    monkeypatch.setattr(scanner_module.enrich, "apex_records", lambda root: {})
    monkeypatch.setattr(scanner_module, "MAX_HOSTS", 5)

    store = Store(tmp_path / "trunc.db")
    scan = Scanner(store)
    snapshot = scan.scan_sync("example.com")
    scan.pool.shutdown(wait=True)

    assert snapshot["status"] == "done"  # internal notes must not degrade the status
    rows, total = store.list_subdomains("example.com")
    assert total == 5
    kept = {row["host"] for row in rows}
    assert {"www.example.com", "api.example.com"} <= kept
    assert "19.example.com" not in kept
    assert "_truncated" in store.get_domain("example.com")["source_errors"]
