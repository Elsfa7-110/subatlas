import time

import pytest

from subatlas.store import Store


@pytest.fixture()
def store(tmp_path):
    return Store(tmp_path / "test.db")


def test_save_and_read(store):
    store.save_passive(
        "example.com",
        {"www.example.com": ["crtsh"], "api.example.com": ["crtsh", "urlscan"]},
        {},
        ["crtsh", "urlscan"],
        apex={"mx": ["10 mail.example.com."]},
    )
    domain = store.get_domain("example.com")
    assert domain["sub_count"] == 2
    assert domain["status"] == "ok"
    assert domain["apex"]["mx"] == ["10 mail.example.com."]

    rows, total = store.list_subdomains("example.com")
    assert total == 2
    assert [r["host"] for r in rows] == ["api.example.com", "www.example.com"]
    assert rows[0]["sources"] == ["crtsh", "urlscan"]


def test_sources_merge_across_scans(store):
    store.save_passive("example.com", {"www.example.com": ["crtsh"]}, {}, ["crtsh"])
    first_seen = store.list_subdomains("example.com")[0][0]["first_seen"]
    time.sleep(0.01)
    store.save_passive("example.com", {"www.example.com": ["urlscan"]}, {}, ["urlscan"])
    row = store.list_subdomains("example.com")[0][0]
    assert row["sources"] == ["crtsh", "urlscan"]
    assert row["first_seen"] == pytest.approx(first_seen)
    assert store.get_domain("example.com")["scan_count"] == 2


def test_enrichment_update_and_filters(store):
    store.save_passive(
        "example.com",
        {"www.example.com": ["crtsh"], "old.example.com": ["crtsh"], "api.example.com": ["crtsh"]},
        {},
        ["crtsh"],
    )
    store.apply_enrichment(
        [
            {
                "host": "www.example.com",
                "a": "1.2.3.4",
                "resolved": True,
                "http_live": True,
                "status_code": 200,
                "title": "Example Domain",
                "server": "nginx",
                "tech": ["WordPress"],
                "cdn": "Cloudflare",
                "tls_issuer": "Let's Encrypt",
                "tls_expires": time.time() + 10 * 86400,
                "tls_valid": True,
            },
            {"host": "api.example.com", "a": "5.6.7.8", "resolved": True, "http_live": False},
        ]
    )
    rows, total = store.list_subdomains("example.com", live_only=True)
    assert total == 1
    assert rows[0]["title"] == "Example Domain"
    assert rows[0]["tech"] == ["WordPress"]

    rows, total = store.list_subdomains("example.com", q="nginx")
    assert total == 1

    summary = store.summary("example.com")
    assert summary["subdomains"] == 3
    assert summary["live"] == 1
    assert summary["resolved"] == 2
    assert summary["behind_cdn"] == 1
    assert summary["enriched"] == 2

    assert store.enriched_hosts("example.com") == {"www.example.com", "api.example.com"}


def test_partial_scan_status(store):
    store.save_passive("example.com", {"www.example.com": ["crtsh"]}, {"wayback": "429"}, ["crtsh"])
    domain = store.get_domain("example.com")
    assert domain["status"] == "partial"
    assert domain["source_errors"] == {"wayback": "429"}


def test_freshness(store):
    assert store.is_fresh("example.com", 3600) is False
    store.save_passive("example.com", {"www.example.com": ["crtsh"]}, {}, ["crtsh"])
    assert store.is_fresh("example.com", 3600) is True
    assert store.is_fresh("example.com", 0) is False


def test_search_and_stats(store):
    store.save_passive("example.com", {"www.example.com": ["crtsh"]}, {}, ["crtsh"])
    assert store.search("www")[0]["host"] == "www.example.com"
    stats = store.stats()
    assert stats["domains"] == 1
    assert stats["subdomains"] == 1


def test_api_keys(store):
    store.create_key("sa_test_key_123", "ci", 2)
    assert store.check_key("sa_test_key_123") is True
    assert store.check_key("sa_test_key_123") is True
    assert store.check_key("sa_test_key_123") is False  # quota exhausted
    assert store.check_key("nope") is False
    assert "sa_test_" in store.list_keys()[0]["key"]
    assert "…" in store.list_keys()[0]["key"]
    assert store.delete_key("sa_test_key_123") is True
    assert store.check_key("sa_test_key_123") is False


def test_jobs_roundtrip(store):
    store.create_job("abc123", "example.com")
    assert store.get_job("abc123")["status"] == "queued"
    store.update_job("abc123", "running", "enriching", {"hosts": 4})
    row = store.get_job("abc123")
    assert row["progress"] == {"hosts": 4}
    store.update_job("abc123", "done", "done", {"hosts": 4})
    assert store.get_job("abc123")["finished_at"] is not None
