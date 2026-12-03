import time

import pytest
from fastapi.testclient import TestClient

import subatlas.api as api_module
from subatlas.api import create_app
from subatlas.scanner import Job
from subatlas.store import Store


@pytest.fixture()
def seeded(tmp_path):
    path = tmp_path / "api.db"
    store = Store(path)
    store.save_passive(
        "example.com",
        {"www.example.com": ["crtsh"], "api.example.com": ["crtsh", "urlscan"], "dead.example.com": ["wayback"]},
        {"scanmalware": "unavailable"},
        ["crtsh", "urlscan", "wayback"],
        apex={"ns": ["ns1.example.com."], "txt": ["v=spf1 -all"]},
    )
    store.apply_enrichment(
        [
            {
                "host": "www.example.com",
                "a": "93.184.216.34",
                "resolved": True,
                "http_live": True,
                "status_code": 200,
                "title": "Example Domain",
                "server": "ECS",
                "tech": ["Next.js"],
                "cdn": "Cloudflare",
                "tls_issuer": "DigiCert",
                "tls_expires": time.time() + 86400 * 20,
                "tls_valid": True,
            },
            {"host": "api.example.com", "a": "93.184.216.35", "resolved": True, "http_live": False},
            {"host": "dead.example.com", "resolved": False, "http_live": False},
        ]
    )
    return path, store


class FakeScanner:
    def __init__(self):
        self.job = Job(id="job123", domain="fresh.com")

    def start(self, domain, source_list=None, do_enrich=True):
        self.job.domain = domain
        return self.job

    def get(self, job_id):
        return self.job if job_id == self.job.id else None


@pytest.fixture()
def client(seeded, monkeypatch):
    path, _ = seeded
    monkeypatch.setattr(api_module, "is_private", lambda domain: False)
    app = create_app(store_path=path, scanner=FakeScanner())
    with TestClient(app) as test_client:
        yield test_client


def test_health_and_meta(client):
    assert client.get("/api/health").json()["ok"] is True
    stats = client.get("/api/stats").json()
    assert stats["subdomains"] == 3
    assert stats["domains"] == 1
    sources = client.get("/api/sources").json()["sources"]
    assert len(sources) >= 26
    assert all("active" in item and "keyed" in item for item in sources)
    assert client.get("/api/domains").json()["domains"][0]["domain"] == "example.com"


def test_domain_payload(client):
    response = client.get("/api/domain/example.com")
    assert response.status_code == 200
    body = response.json()
    assert body["domain"] == "example.com"
    assert body["total"] == 3
    assert body["meta"]["status"] == "partial"
    assert body["meta"]["apex"]["txt"] == ["v=spf1 -all"]
    assert body["summary"]["live"] == 1
    host = next(row for row in body["rows"] if row["host"] == "www.example.com")
    assert host["status_code"] == 200
    assert host["tech"] == ["Next.js"]
    assert host["tls_days"] in (19, 20)


def test_domain_filters(client):
    live = client.get("/api/domain/example.com?live=true").json()
    assert live["total"] == 1
    assert live["rows"][0]["host"] == "www.example.com"

    search = client.get("/api/domain/example.com?q=digicert").json()
    assert search["total"] == 1

    paged = client.get("/api/domain/example.com?limit=2&page=2").json()
    assert paged["pages"] == 2
    assert len(paged["rows"]) == 1


def test_domain_validation_and_404(client):
    assert client.get("/api/domain/not-a-domain").status_code == 400
    assert client.get("/api/domain/unknown-domain.com").status_code == 404


def test_scan_cached_and_job(client):
    cached = client.post("/api/scan", json={"domain": "example.com"})
    assert cached.status_code == 200
    assert cached.json()["cached"] is True

    fresh = client.post("/api/scan", json={"domain": "fresh.com"})
    assert fresh.json()["cached"] is False
    assert fresh.json()["job_id"] == "job123"
    job = client.get("/api/jobs/job123").json()
    assert job["domain"] == "fresh.com"
    assert client.get("/api/jobs/missing").status_code == 404

    bad = client.post("/api/scan", json={"domain": "fresh.com", "sources": ["nope"]})
    assert bad.status_code == 400
    assert client.post("/api/scan", json={"domain": "http://fresh.com/x"}).status_code == 400


def test_exports(client):
    csv_body = client.get("/api/export/example.com.csv")
    assert csv_body.status_code == 200
    assert "www.example.com" in csv_body.text
    assert "text/csv" in csv_body.headers["content-type"]

    as_json = client.get("/api/export/example.com.json").json()
    assert as_json["total"] == 3
    assert any(item["host"] == "api.example.com" for item in as_json["subdomains"])

    as_text = client.get("/api/export/example.com.txt").text
    assert as_text.count("\n") == 3

    assert client.get("/api/export/unknown.com.csv").status_code == 404
    assert client.get("/api/export/example.com.yaml").status_code == 400


def test_search_and_ui(client):
    results = client.get("/api/search?q=api").json()["results"]
    assert results[0]["host"] == "api.example.com"
    assert client.get("/api/search?q=a").status_code == 422
    index = client.get("/")
    assert index.status_code == 200
    assert "subatlas" in index.text.lower()
    assert client.get("/d/example.com").status_code == 200
