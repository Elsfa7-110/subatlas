"""SQLite persistence: domains, subdomains, scans, jobs and API keys."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterable, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS domains (
    domain        TEXT PRIMARY KEY,
    status        TEXT NOT NULL DEFAULT 'ok',
    sources_ok    TEXT NOT NULL DEFAULT '[]',
    source_errors TEXT NOT NULL DEFAULT '{}',
    apex          TEXT NOT NULL DEFAULT '{}',
    sub_count     INTEGER NOT NULL DEFAULT 0,
    live_count    INTEGER NOT NULL DEFAULT 0,
    first_scan    REAL NOT NULL,
    last_scan     REAL NOT NULL,
    scan_count    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS subdomains (
    host        TEXT PRIMARY KEY,
    root        TEXT NOT NULL,
    sources     TEXT NOT NULL DEFAULT '[]',
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    resolved    INTEGER NOT NULL DEFAULT 0,
    a           TEXT,
    aaaa        TEXT,
    cname       TEXT,
    mx          TEXT,
    ns          TEXT,
    txt         TEXT,
    http_live   INTEGER NOT NULL DEFAULT 0,
    status_code INTEGER,
    final_url   TEXT,
    title       TEXT,
    server      TEXT,
    tech        TEXT,
    cdn         TEXT,
    tls_issuer  TEXT,
    tls_expires REAL,
    tls_valid   INTEGER,
    enriched_at REAL
);

CREATE INDEX IF NOT EXISTS idx_sub_root ON subdomains(root);
CREATE INDEX IF NOT EXISTS idx_sub_live ON subdomains(root, http_live);
CREATE INDEX IF NOT EXISTS idx_sub_last ON subdomains(last_seen);

CREATE TABLE IF NOT EXISTS jobs (
    id          TEXT PRIMARY KEY,
    domain      TEXT NOT NULL,
    status      TEXT NOT NULL,
    phase       TEXT,
    progress    TEXT NOT NULL DEFAULT '{}',
    created_at  REAL NOT NULL,
    finished_at REAL,
    error       TEXT
);

CREATE TABLE IF NOT EXISTS api_keys (
    key         TEXT PRIMARY KEY,
    label       TEXT,
    daily_limit INTEGER NOT NULL DEFAULT 5000,
    created_at  REAL NOT NULL,
    last_used   REAL,
    used_today  INTEGER NOT NULL DEFAULT 0,
    used_day    TEXT
);
"""

SORTS = {
    "host": "host ASC",
    "host_desc": "host DESC",
    "status": "http_live DESC, status_code ASC, host ASC",
    "newest": "first_seen DESC",
    "seen": "last_seen DESC",
    "tls": "tls_expires ASC NULLS LAST",
}


def _loads(value: Any, default: Any) -> Any:
    if value in (None, ""):
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


class Store:
    """Thread-safe-by-connection SQLite store (WAL)."""

    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.Lock()
        self.init()

    # ------------------------------------------------------------------ infra
    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=10000")
            yield conn
        finally:
            conn.close()

    def init(self) -> None:
        with self._write_lock, self._conn() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript(SCHEMA)

    # --------------------------------------------------------------- scanning
    def save_passive(
        self,
        root: str,
        hosts: dict[str, Sequence[str]],
        errors: dict[str, str],
        sources_ok: Sequence[str],
        apex: dict | None = None,
    ) -> None:
        """Upsert passively discovered hosts, merging with previously seen sources."""
        now = time.time()
        with self._write_lock, self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing: dict[str, list[str]] = {}
                first_seen: dict[str, float] = {}
                for row in conn.execute("SELECT host, sources, first_seen FROM subdomains WHERE root = ?", (root,)):
                    existing[row["host"]] = _loads(row["sources"], [])
                    first_seen[row["host"]] = row["first_seen"]
                rows = []
                for host, sources in hosts.items():
                    merged = sorted(set(existing.get(host, [])) | set(sources))
                    rows.append((host, root, json.dumps(merged), min(first_seen.get(host, now), now), now))
                conn.executemany(
                    """
                    INSERT INTO subdomains (host, root, sources, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(host) DO UPDATE SET
                        sources = excluded.sources,
                        last_seen = excluded.last_seen,
                        first_seen = MIN(subdomains.first_seen, excluded.first_seen)
                    """,
                    rows,
                )
                counts = conn.execute(
                    "SELECT COUNT(*) AS total, COALESCE(SUM(http_live), 0) AS live FROM subdomains WHERE root = ?",
                    (root,),
                ).fetchone()
                conn.execute(
                    """
                    INSERT INTO domains (domain, status, sources_ok, source_errors, apex, sub_count, live_count,
                                         first_scan, last_scan, scan_count)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                    ON CONFLICT(domain) DO UPDATE SET
                        status = excluded.status,
                        sources_ok = excluded.sources_ok,
                        source_errors = excluded.source_errors,
                        apex = excluded.apex,
                        sub_count = excluded.sub_count,
                        live_count = excluded.live_count,
                        last_scan = excluded.last_scan,
                        scan_count = domains.scan_count + 1
                    """,
                    (
                        root,
                        "partial" if errors else "ok",
                        json.dumps(sorted(sources_ok)),
                        json.dumps(errors),
                        json.dumps(apex or {}),
                        counts["total"],
                        counts["live"],
                        now,
                        now,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def apply_enrichment(self, rows: Iterable[dict]) -> None:
        payload = [
            (
                r.get("a"),
                r.get("aaaa"),
                r.get("cname"),
                r.get("mx"),
                r.get("ns"),
                r.get("txt"),
                1 if r.get("resolved") else 0,
                1 if r.get("http_live") else 0,
                r.get("status_code"),
                r.get("final_url"),
                r.get("title"),
                r.get("server"),
                json.dumps(r.get("tech") or []),
                r.get("cdn"),
                r.get("tls_issuer"),
                r.get("tls_expires"),
                r.get("tls_valid"),
                time.time(),
                r["host"],
            )
            for r in rows
        ]
        if not payload:
            return
        with self._write_lock, self._conn() as conn:
            conn.executemany(
                """
                UPDATE subdomains SET
                    a = ?, aaaa = ?, cname = ?, mx = ?, ns = ?, txt = ?,
                    resolved = ?, http_live = ?, status_code = ?, final_url = ?, title = ?,
                    server = ?, tech = ?, cdn = ?, tls_issuer = ?, tls_expires = ?, tls_valid = ?,
                    enriched_at = ?
                WHERE host = ?
                """,
                payload,
            )

    def finish_scan(self, root: str, status: str, errors: dict[str, str], sources_ok: Sequence[str]) -> None:
        with self._write_lock, self._conn() as conn:
            counts = conn.execute(
                "SELECT COUNT(*) AS total, COALESCE(SUM(http_live), 0) AS live FROM subdomains WHERE root = ?",
                (root,),
            ).fetchone()
            conn.execute(
                """
                UPDATE domains SET status = ?, sources_ok = ?, source_errors = ?, sub_count = ?,
                                   live_count = ?, last_scan = ?
                WHERE domain = ?
                """,
                (
                    status,
                    json.dumps(sorted(sources_ok)),
                    json.dumps(errors),
                    counts["total"],
                    counts["live"],
                    time.time(),
                    root,
                ),
            )

    def set_apex(self, root: str, apex: dict) -> None:
        with self._write_lock, self._conn() as conn:
            conn.execute("UPDATE domains SET apex = ? WHERE domain = ?", (json.dumps(apex), root))

    # ----------------------------------------------------------------- reads
    def get_domain(self, root: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM domains WHERE domain = ?", (root,)).fetchone()
        if not row:
            return None
        data = dict(row)
        data["sources_ok"] = _loads(data["sources_ok"], [])
        data["source_errors"] = _loads(data["source_errors"], {})
        data["apex"] = _loads(data["apex"], {})
        return data

    def list_subdomains(
        self,
        root: str,
        q: str | None = None,
        live_only: bool = False,
        sort: str = "host",
        offset: int = 0,
        limit: int = 200,
    ) -> tuple[list[dict], int]:
        where = ["root = ?"]
        params: list[Any] = [root]
        if q:
            like = f"%{q.strip()}%"
            where.append(
                "(host LIKE ? OR title LIKE ? OR a LIKE ? OR cname LIKE ? OR server LIKE ? OR tls_issuer LIKE ?)"
            )
            params.extend([like] * 6)
        if live_only:
            where.append("http_live = 1")
        clause = " AND ".join(where)
        order = SORTS.get(sort, SORTS["host"])
        with self._conn() as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM subdomains WHERE {clause}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM subdomains WHERE {clause} ORDER BY {order} LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()
        return [self._row(r) for r in rows], total

    def all_rows(self, root: str) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM subdomains WHERE root = ?", (root,)).fetchall()
        return [self._row(r) for r in rows]

    @staticmethod
    def _row(row: sqlite3.Row) -> dict:
        data = dict(row)
        data["sources"] = _loads(data["sources"], [])
        data["tech"] = _loads(data.get("tech"), [])
        data["resolved"] = bool(data["resolved"])
        data["http_live"] = bool(data["http_live"])
        data["tls_valid"] = None if data["tls_valid"] is None else bool(data["tls_valid"])
        return data

    def summary(self, root: str) -> dict:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS subdomains,
                       COALESCE(SUM(http_live), 0) AS live,
                       COALESCE(SUM(resolved), 0) AS resolved,
                       COUNT(DISTINCT a) AS ips,
                       COALESCE(SUM(CASE WHEN enriched_at IS NOT NULL THEN 1 ELSE 0 END), 0) AS enriched,
                       COALESCE(SUM(CASE WHEN tls_expires IS NOT NULL
                                         AND tls_expires < ? THEN 1 ELSE 0 END), 0) AS tls_expiring,
                       COALESCE(SUM(CASE WHEN cdn IS NOT NULL AND cdn != '' THEN 1 ELSE 0 END), 0) AS behind_cdn
                FROM subdomains WHERE root = ?
                """,
                (time.time() + 30 * 86400, root),
            ).fetchone()
        return dict(row)

    def enriched_hosts(self, root: str) -> set[str]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT host FROM subdomains WHERE root = ? AND enriched_at IS NOT NULL", (root,)
            ).fetchall()
        return {row["host"] for row in rows}

    def stats(self) -> dict:
        with self._conn() as conn:
            sub = conn.execute(
                """
                SELECT COUNT(*) AS subdomains,
                       COALESCE(SUM(http_live), 0) AS live,
                       COUNT(DISTINCT a) AS ips,
                       COUNT(DISTINCT root) AS roots
                FROM subdomains
                """
            ).fetchone()
            domains = conn.execute("SELECT COUNT(*) FROM domains").fetchone()[0]
            jobs = conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
            last = conn.execute("SELECT MAX(last_seen) FROM subdomains").fetchone()[0]
        return {
            "subdomains": sub["subdomains"],
            "live": sub["live"],
            "ips": sub["ips"],
            "roots": sub["roots"],
            "domains": domains,
            "scans": jobs,
            "last_seen": last,
        }

    def domains(self, limit: int = 50, offset: int = 0) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT domain, status, sub_count, live_count, last_scan FROM domains "
                "ORDER BY last_scan DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [dict(r) for r in rows]

    def search(self, q: str, limit: int = 20) -> list[dict]:
        like = f"%{q.strip()}%"
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT host, root, a, status_code, http_live, title
                FROM subdomains
                WHERE host LIKE ? OR title LIKE ?
                ORDER BY http_live DESC, LENGTH(host) ASC
                LIMIT ?
                """,
                (like, like, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def is_fresh(self, root: str, ttl: float) -> bool:
        if ttl <= 0:
            return False
        with self._conn() as conn:
            row = conn.execute("SELECT last_scan FROM domains WHERE domain = ?", (root,)).fetchone()
        return bool(row and time.time() - row["last_scan"] < ttl)

    # ------------------------------------------------------------------ jobs
    def create_job(self, job_id: str, domain: str) -> None:
        with self._write_lock, self._conn() as conn:
            conn.execute(
                "INSERT INTO jobs (id, domain, status, phase, progress, created_at) "
                "VALUES (?, ?, 'queued', 'queued', '{}', ?)",
                (job_id, domain, time.time()),
            )

    def update_job(self, job_id: str, status: str, phase: str | None, progress: dict, error: str | None = None) -> None:
        with self._write_lock, self._conn() as conn:
            conn.execute(
                "UPDATE jobs SET status = ?, phase = ?, progress = ?, error = ?, finished_at = ? WHERE id = ?",
                (
                    status,
                    phase,
                    json.dumps(progress),
                    error,
                    time.time() if status in {"done", "error"} else None,
                    job_id,
                ),
            )

    def get_job(self, job_id: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if not row:
            return None
        data = dict(row)
        data["progress"] = _loads(data["progress"], {})
        return data

    def recent_scans(self, domain: str, limit: int = 5) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT id, status, created_at, finished_at FROM jobs "
                "WHERE domain = ? ORDER BY created_at DESC LIMIT ?",
                (domain, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # -------------------------------------------------------------- api keys
    def create_key(self, key: str, label: str, daily_limit: int = 5000) -> None:
        with self._write_lock, self._conn() as conn:
            conn.execute(
                "INSERT INTO api_keys (key, label, daily_limit, created_at) VALUES (?, ?, ?, ?)",
                (key, label, daily_limit, time.time()),
            )

    def delete_key(self, key: str) -> bool:
        with self._write_lock, self._conn() as conn:
            cur = conn.execute("DELETE FROM api_keys WHERE key = ?", (key,))
            return cur.rowcount > 0

    def list_keys(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT key, label, daily_limit, created_at, last_used, used_today, used_day "
                "FROM api_keys ORDER BY created_at DESC"
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["key"] = item["key"][:8] + "…" + item["key"][-4:]
            out.append(item)
        return out

    def check_key(self, key: str) -> bool:
        """Validate a key and consume one unit of its daily quota."""
        if not key:
            return False
        day = time.strftime("%Y-%m-%d", time.gmtime())
        with self._write_lock, self._conn() as conn:
            row = conn.execute(
                "SELECT daily_limit, used_today, used_day FROM api_keys WHERE key = ?", (key,)
            ).fetchone()
            if not row:
                return False
            used = row["used_today"] if row["used_day"] == day else 0
            if row["daily_limit"] > 0 and used >= row["daily_limit"]:
                return False
            conn.execute(
                "UPDATE api_keys SET used_today = ?, used_day = ?, last_used = ? WHERE key = ?",
                (used + 1, day, time.time(), key),
            )
        return True
