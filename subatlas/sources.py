"""Passive collection layer: the vendored engine plus SubAtlas' own sources."""

from __future__ import annotations

import os
import threading
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from .config import MAX_RAW_HOSTS, SOURCE_TIMEOUT, SOURCE_WORKERS
from .extra_sources import EXTRA_SOURCE_INFO, EXTRA_SOURCES, KEYED
from .vendor import sefofinder_core as sf

SOURCES: dict[str, Callable] = {**sf.SOURCES, **EXTRA_SOURCES}
SOURCE_INFO: dict[str, sf.SourceInfo] = {**sf.SOURCE_INFO, **EXTRA_SOURCE_INFO}

normalize_domain = sf.normalize_domain
in_scope = sf.in_scope


def default_sources() -> list[str]:
    """Every keyless source, plus the keyed ones whose free API key is configured."""
    return [
        name
        for name in SOURCE_INFO
        if name not in KEYED or os.environ.get(KEYED[name], "").strip()
    ]


DEFAULT_SOURCES = default_sources()


@dataclass
class CollectResult:
    hosts: dict[str, list[str]] = field(default_factory=dict)
    ok: list[str] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    per_source: dict[str, int] = field(default_factory=dict)


def collect(
    root: str,
    sources: Iterable[str] | None = None,
    timeout: float = SOURCE_TIMEOUT,
    workers: int = SOURCE_WORKERS,
    on_event: Callable[[str, bool, int, str | None, int], None] | None = None,
    cancel: threading.Event | None = None,
) -> CollectResult:
    """Query every passive source concurrently, merging hosts per source.

    ``on_event(name, ok, found, error, total_hosts)`` fires as each source settles so
    the API can stream progress to the browser.
    """
    root = normalize_domain(root)
    selected = list(dict.fromkeys(s.strip().lower() for s in (sources or default_sources()) if s and s.strip()))
    unknown = sorted(set(selected) - set(SOURCES))
    if unknown:
        raise ValueError("Unknown source(s): " + ", ".join(unknown))
    if not selected:
        raise ValueError("Select at least one source.")

    result = CollectResult()
    lock = threading.Lock()
    pool_size = max(1, min(workers, len(selected)))

    def run(name: str) -> tuple[str, set[str] | None, str | None]:
        if cancel is not None and cancel.is_set():
            return name, None, "cancelled"
        try:
            return name, set(SOURCES[name](root, float(timeout))), None
        except Exception as exc:  # noqa: BLE001 - isolate per-source failures
            return name, None, (str(exc) or exc.__class__.__name__)[:240]

    with ThreadPoolExecutor(max_workers=pool_size) as pool:
        futures = [pool.submit(run, name) for name in selected]
        for future in as_completed(futures):
            name, hosts, error = future.result()
            with lock:
                if hosts is None:
                    result.errors[name] = error or "failed"
                    result.per_source[name] = 0
                else:
                    scoped = {h for h in hosts if in_scope(h, root)}
                    result.ok.append(name)
                    result.per_source[name] = len(scoped)
                    for host in scoped:
                        result.hosts.setdefault(host, []).append(name)
                total_hosts = len(result.hosts)
            if on_event:
                on_event(name, hosts is not None, result.per_source.get(name, 0), error, total_hosts)

    if len(result.hosts) > MAX_RAW_HOSTS:
        ranked = sorted(result.hosts.items(), key=lambda kv: (-len(kv[1]), len(kv[0]), kv[0]))[:MAX_RAW_HOSTS]
        result.hosts = dict(ranked)
        result.errors["_truncated"] = f"raw host cap reached — kept the {MAX_RAW_HOSTS} most corroborated"

    for host in result.hosts:
        result.hosts[host] = sorted(set(result.hosts[host]))
    return result


def source_catalog() -> list[dict]:
    active = set(default_sources())
    return [
        {
            "id": key,
            "name": info.name,
            "description": info.description,
            "auth": info.auth,
            "keyed": key in KEYED,
            "active": key in active,
        }
        for key, info in SOURCE_INFO.items()
    ]
