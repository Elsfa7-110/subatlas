"""Runtime configuration, all overridable through environment variables."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _path(name: str, default: Path) -> Path:
    return Path(os.environ.get(name, str(default))).expanduser()


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


DATA_DIR = _path("SUBATLAS_DATA", BASE_DIR / "data")
DB_PATH = _path("SUBATLAS_DB", DATA_DIR / "subatlas.db")
WEB_DIR = _path("SUBATLAS_WEB", BASE_DIR / "web")

# How long a stored domain is considered fresh (seconds). Set 0 to always rescan.
CACHE_TTL = _int("SUBATLAS_CACHE_TTL", 6 * 3600)
# Per-source network budget (seconds).
SOURCE_TIMEOUT = _float("SUBATLAS_SOURCE_TIMEOUT", 25.0)
# Parallel passive sources per scan.
SOURCE_WORKERS = _int("SUBATLAS_SOURCE_WORKERS", 6)
# Upper bound on hosts enriched with DNS/HTTP/TLS per scan.
MAX_ENRICH = _int("SUBATLAS_MAX_ENRICH", 400)
# Upper bound on hosts kept per scan (protects the store from wildcard explosions).
MAX_HOSTS = _int("SUBATLAS_MAX_HOSTS", 20000)
# Absolute cap on raw hosts held in memory before ranking (protects against wildcard floods).
MAX_RAW_HOSTS = _int("SUBATLAS_MAX_RAW_HOSTS", 120000)
# Enrichment network budgets (seconds).
DNS_WORKERS = _int("SUBATLAS_DNS_WORKERS", 32)
HTTP_WORKERS = _int("SUBATLAS_HTTP_WORKERS", 24)
HTTP_TIMEOUT = _float("SUBATLAS_HTTP_TIMEOUT", 8.0)
ENRICH_DEADLINE = _float("SUBATLAS_ENRICH_DEADLINE", 150.0)

# Concurrent scan jobs (one process).
SCAN_WORKERS = _int("SUBATLAS_SCAN_WORKERS", 2)
# Requests per minute per client before HTTP 429.
RATE_LIMIT_PER_MIN = _int("SUBATLAS_RATE_LIMIT", 120)
# Scans per hour per client.
SCAN_LIMIT_PER_HOUR = _int("SUBATLAS_SCAN_LIMIT", 30)

TRUST_PROXY = os.environ.get("SUBATLAS_TRUST_PROXY", "0") == "1"
USER_AGENT = os.environ.get("SUBATLAS_USER_AGENT", "SubAtlas/1.0 (+https://github.com/Elsfa7-110/subatlas)")
