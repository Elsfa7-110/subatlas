"""Scan orchestration: passive collection, then enrichment, with live progress."""

from __future__ import annotations

import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from . import enrich, sources
from .config import MAX_ENRICH, MAX_HOSTS, SCAN_WORKERS, SOURCE_TIMEOUT
from .store import Store

# Labels that usually hide interesting services, used to prioritise enrichment.
PRIORITY_LABELS = {
    "www", "api", "app", "mail", "webmail", "smtp", "imap", "dev", "staging", "stage", "test",
    "qa", "uat", "admin", "portal", "vpn", "git", "gitlab", "jenkins", "ci", "sso", "auth",
    "login", "accounts", "id", "internal", "intranet", "docs", "support", "status", "cdn",
    "static", "assets", "img", "media", "db", "sql", "backup", "ftp", "grafana", "kibana",
    "monitor", "metrics", "shop", "pay", "billing", "beta", "demo", "sandbox",
}


def rank_host(host: str, source_list: list[str], root: str) -> tuple:
    """Order hosts for enrichment: most corroborated, then most meaningful, then shortest."""
    prefix = host[: -(len(root) + 1)] if host.endswith("." + root) else host
    labels = prefix.split(".") if prefix else []
    score = 0.0
    for depth, label in enumerate(reversed(labels)):
        if label in PRIORITY_LABELS:
            score += max(1.0, 3.0 - depth)
        if label.isdigit() or len(label) > 24:
            score -= 0.75
        if "-" in label:
            score -= 0.25
    return (-len(source_list), -score, len(host), host)


@dataclass
class Job:
    id: str
    domain: str
    status: str = "queued"
    phase: str = "queued"
    error: str | None = None
    created_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    progress: dict = field(
        default_factory=lambda: {
            "sources_total": 0,
            "sources_done": 0,
            "sources_ok": 0,
            "sources_failed": 0,
            "hosts": 0,
            "enrich_total": 0,
            "enriched": 0,
            "events": {},
        }
    )
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def snapshot(self) -> dict:
        with self.lock:
            data = dict(self.progress)
            data["events"] = {k: dict(v) for k, v in self.progress["events"].items()}
        return {
            "id": self.id,
            "domain": self.domain,
            "status": self.status,
            "phase": self.phase,
            "error": self.error,
            "created_at": self.created_at,
            "finished_at": self.finished_at,
            "elapsed": round((self.finished_at or time.time()) - self.created_at, 2),
            "progress": data,
        }


class Scanner:
    def __init__(self, store: Store, max_workers: int = SCAN_WORKERS):
        self.store = store
        self.pool = ThreadPoolExecutor(max_workers=max_workers)
        self.jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    # ----------------------------------------------------------------- public
    def start(self, domain: str, source_list: list[str] | None = None, do_enrich: bool = True) -> Job:
        with self._lock:
            for job in self.jobs.values():
                if job.domain == domain and job.status in {"queued", "running"}:
                    return job
            job = Job(id=uuid.uuid4().hex[:12], domain=domain)
            self.jobs[job.id] = job
        self.store.create_job(job.id, domain)
        self.pool.submit(self._run, job, source_list, do_enrich)
        return job

    def get(self, job_id: str) -> Job | None:
        return self.jobs.get(job_id)

    def scan_sync(self, domain: str, source_list: list[str] | None = None, do_enrich: bool = True) -> dict:
        job = self.start(domain, source_list, do_enrich)
        while job.status in {"queued", "running"}:
            time.sleep(0.2)
        return job.snapshot()

    # ---------------------------------------------------------------- internal
    def _publish(self, job: Job, force: bool = False) -> None:
        now = time.time()
        last = getattr(job, "_last_write", 0.0)
        if force or now - last > 0.6:
            job._last_write = now
            self.store.update_job(job.id, job.status, job.phase, job.snapshot()["progress"], job.error)

    def _run(self, job: Job, source_list: list[str] | None, do_enrich: bool) -> None:
        job.status = "running"
        job.phase = "collecting"
        selected = source_list or sources.default_sources()
        with job.lock:
            job.progress["sources_total"] = len(selected)
        self._publish(job, force=True)

        def on_source(name: str, ok: bool, found: int, error: str | None, total_hosts: int = 0) -> None:
            with job.lock:
                job.progress["sources_done"] += 1
                job.progress["sources_ok" if ok else "sources_failed"] += 1
                job.progress["events"][name] = {"ok": ok, "count": found, "error": error}
                job.progress["hosts"] = total_hosts
            self._publish(job)

        try:
            result = sources.collect(
                job.domain,
                sources=selected,
                timeout=SOURCE_TIMEOUT,
                on_event=on_source,
            )
            with job.lock:
                job.progress["hosts"] = len(result.hosts)
            self._publish(job, force=True)

            if not result.hosts and result.errors and len(result.errors) == len(selected):
                raise RuntimeError("Every passive source failed — the network may be blocked.")

            job.phase = "saving"
            self._publish(job)

            # Rank once: the best hosts are what we store and enrich, so a single
            # noisy source cannot bury real names under wildcard junk.
            probed = self.store.enriched_hosts(job.domain)
            ranked = sorted(
                result.hosts.items(),
                key=lambda kv: (kv[0] in probed, *rank_host(kv[0], kv[1], job.domain)),
            )
            if len(ranked) > MAX_HOSTS:
                result.errors["_truncated"] = f"kept the {MAX_HOSTS} most meaningful of {len(ranked)} hosts"
                ranked = ranked[:MAX_HOSTS]
            self.store.save_passive(job.domain, dict(ranked), result.errors, result.ok)

            if do_enrich and result.hosts:
                job.phase = "enriching"
                targets = [host for host, _ in ranked[:MAX_ENRICH]]
                with job.lock:
                    job.progress["enrich_total"] = len(targets)
                self._publish(job, force=True)

                def on_progress(done: int, total: int) -> None:
                    with job.lock:
                        job.progress["enriched"] = done
                    self._publish(job)

                batch: list[dict] = []
                for row in enrich.enrich_many(targets, on_progress=on_progress):
                    batch.append(row)
                    if len(batch) >= 20:
                        self.store.apply_enrichment(batch)
                        batch = []
                if batch:
                    self.store.apply_enrichment(batch)

            job.phase = "dns-records"
            self._publish(job)
            try:
                apex = enrich.apex_records(job.domain)
                if apex:
                    self.store.set_apex(job.domain, apex)
            except Exception:  # noqa: BLE001 - apex records are a bonus
                pass

            real_errors = {key: value for key, value in result.errors.items() if not key.startswith("_")}
            status = "partial" if real_errors else "ok"
            self.store.finish_scan(job.domain, status, result.errors, result.ok)

            with job.lock:
                job.progress["phase"] = "done"
            job.phase = "done"
            job.status = "done"
            job.finished_at = time.time()
            self._publish(job, force=True)
        except Exception as exc:  # noqa: BLE001 - surface the failure to the client
            job.status = "error"
            job.phase = "error"
            job.error = str(exc)[:400] or exc.__class__.__name__
            job.finished_at = time.time()
            self._publish(job, force=True)
