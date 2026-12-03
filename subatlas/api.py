"""HTTP API and web UI for SubAtlas."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from . import __version__, config, sources
from .enrich import _answers
from .scanner import Scanner
from .store import Store

PUBLIC_HTML = Path(config.WEB_DIR) / "index.html"


# --------------------------------------------------------------------- helpers
class Buckets:
    """Tiny in-process sliding-window limiter."""

    def __init__(self) -> None:
        self._hits: dict[str, list[float]] = {}

    def allow(self, key: str, limit: int, window: float) -> tuple[bool, int]:
        if limit <= 0:
            return True, 0
        now = time.time()
        hits = [t for t in self._hits.get(key, []) if now - t < window]
        if len(hits) >= limit:
            retry = int(window - (now - hits[0])) + 1
            self._hits[key] = hits
            return False, retry
        hits.append(now)
        self._hits[key] = hits
        if len(self._hits) > 5000:  # opportunistic cleanup
            for k in [k for k, v in self._hits.items() if not v or now - v[-1] > 3600]:
                self._hits.pop(k, None)
        return True, 0


def client_ip(request: Request) -> str:
    if config.TRUST_PROXY:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        real = request.headers.get("x-real-ip")
        if real:
            return real.strip()
    return request.client.host if request.client else "unknown"


def clean_domain(value: str) -> str:
    value = (value or "").strip().lower()
    if not value:
        raise HTTPException(status_code=400, detail="Domain is required.")
    if "://" in value or "/" in value or " " in value or "@" in value:
        raise HTTPException(status_code=400, detail="Enter a root domain like example.com — no scheme, path or email.")
    try:
        host = sources.normalize_domain(value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc) or "Invalid domain.") from exc
    if host.count(".") < 1:
        raise HTTPException(status_code=400, detail="Enter a root domain like example.com.")
    if len(host) > 253:
        raise HTTPException(status_code=400, detail="Domain is too long.")
    return host


def is_private(host: str) -> bool:
    """Block scans that would resolve into private / link-local address space."""
    for record in _answers(host, "A"):
        try:
            address = ipaddress.ip_address(record)
        except ValueError:
            continue
        if address.is_private or address.is_loopback or address.is_link_local or address.is_reserved:
            return True
    return False


def row_out(row: dict) -> dict:
    tls_expires = row.get("tls_expires")
    row = dict(row)
    row["tls_days"] = int((tls_expires - time.time()) // 86400) if tls_expires else None
    return row


# ------------------------------------------------------------------------- app
def create_app(store_path: str | Path | None = None, scanner: Scanner | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        store = Store(store_path or config.DB_PATH)
        app.state.store = store
        app.state.scanner = scanner or Scanner(store)
        app.state.buckets = Buckets()
        app.state.started = time.time()
        yield
        if scanner is None:
            app.state.scanner.pool.shutdown(wait=False)

    app = FastAPI(
        title="SubAtlas API",
        version=__version__,
        description=(
            "Open subdomain intelligence. Aggregate 15 passive sources, then resolve DNS, HTTP and TLS "
            "for every host. Free, no account required."
        ),
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )
    app.add_middleware(GZipMiddleware, minimum_size=800)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        if request.url.path.startswith("/api"):
            response.headers.setdefault("Access-Control-Allow-Origin", "*")
        else:
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'",
            )
        return response

    # ---------------------------------------------------------------- meta
    @app.get("/api/health", tags=["meta"])
    def health():
        return {"ok": True, "version": __version__, "uptime": round(time.time() - app.state.started, 1)}

    @app.get("/api/stats", tags=["meta"])
    def stats():
        data = app.state.store.stats()
        data["version"] = __version__
        data["sources"] = len(sources.SOURCE_INFO)
        return data

    @app.get("/api/sources", tags=["meta"])
    def source_list():
        return {"sources": sources.source_catalog()}

    @app.get("/api/domains", tags=["meta"])
    def domains(limit: int = Query(30, ge=1, le=200), offset: int = Query(0, ge=0)):
        return {"domains": app.state.store.domains(limit=limit, offset=offset)}

    # ---------------------------------------------------------------- scan
    @app.post("/api/scan", tags=["scan"])
    def scan(request: Request, payload: dict[str, Any]):
        store: Store = app.state.store
        buckets: Buckets = app.state.buckets
        domain = clean_domain(str(payload.get("domain", "")))
        source_list = payload.get("sources")
        if source_list is not None:
            if not isinstance(source_list, list):
                raise HTTPException(status_code=400, detail="sources must be a list of source ids.")
            unknown = sorted(set(map(str, source_list)) - set(sources.SOURCE_INFO))
            if unknown:
                raise HTTPException(status_code=400, detail="Unknown source(s): " + ", ".join(unknown))
        refresh = bool(payload.get("refresh"))

        api_key = request.headers.get("x-api-key", "")
        if not (api_key and store.check_key(api_key)):
            ok, retry = buckets.allow(f"scan:{client_ip(request)}", config.SCAN_LIMIT_PER_HOUR, 3600)
            if not ok:
                raise HTTPException(
                    status_code=429,
                    detail=f"Scan limit reached. Try again in {retry}s.",
                    headers={"Retry-After": str(retry)},
                )

        if is_private(domain):
            raise HTTPException(
                status_code=400, detail="That domain resolves to a private address; refusing to probe it."
            )

        if not refresh and store.is_fresh(domain, config.CACHE_TTL):
            return {"domain": domain, "cached": True, "job_id": None, "scan": store.get_domain(domain)}

        job = app.state.scanner.start(domain, source_list)
        return {"domain": domain, "cached": False, "job_id": job.id, "running": job.status in {"queued", "running"}}

    @app.get("/api/jobs/{job_id}", tags=["scan"])
    def job(job_id: str):
        found = app.state.scanner.get(job_id)
        if found:
            return found.snapshot()
        stored = app.state.store.get_job(job_id)
        if not stored:
            raise HTTPException(status_code=404, detail="Unknown job id.")
        return stored

    # -------------------------------------------------------------- domain
    @app.get("/api/domain/{domain}", tags=["domain"])
    def domain(
        domain: str,
        q: str | None = Query(None, max_length=120),
        live: bool = Query(False),
        sort: str = Query("host"),
        page: int = Query(1, ge=1),
        limit: int = Query(200, ge=1, le=1000),
    ):
        store: Store = app.state.store
        root = clean_domain(domain)
        row = store.get_domain(root)
        if not row:
            raise HTTPException(
                status_code=404, detail=f"{root} has not been indexed yet. POST /api/scan to collect it."
            )
        rows, total = store.list_subdomains(
            root, q=q, live_only=live, sort=sort, offset=(page - 1) * limit, limit=limit
        )
        return {
            "domain": root,
            "meta": {
                "status": row["status"],
                "indexed_at": row["last_scan"],
                "first_scan": row["first_scan"],
                "scan_count": row["scan_count"],
                "sources_ok": row["sources_ok"],
                "source_errors": row["source_errors"],
                "apex": row["apex"],
                "cache_ttl": config.CACHE_TTL,
                "fresh": store.is_fresh(root, config.CACHE_TTL),
            },
            "summary": store.summary(root),
            "total": total,
            "page": page,
            "limit": limit,
            "pages": max(1, -(-total // limit)),
            "rows": [row_out(r) for r in rows],
            "recent_scans": store.recent_scans(root),
        }

    @app.get("/api/search", tags=["domain"])
    def search(q: str = Query(..., min_length=2, max_length=100), limit: int = Query(20, ge=1, le=100)):
        return {"results": app.state.store.search(q, limit)}

    @app.get("/api/export/{domain}.{fmt}", tags=["domain"])
    def export(domain: str, fmt: str):
        store: Store = app.state.store
        root = clean_domain(domain)
        rows = store.all_rows(root)
        if not rows:
            raise HTTPException(status_code=404, detail="Nothing indexed for that domain yet.")
        rows.sort(key=lambda r: r["host"])
        if fmt == "json":
            payload = {
                "domain": root,
                "exported_at": time.time(),
                "total": len(rows),
                "subdomains": [
                    {
                        "host": r["host"],
                        "a": r["a"],
                        "aaaa": r["aaaa"],
                        "cname": r["cname"],
                        "status": r["status_code"],
                        "title": r["title"],
                        "server": r["server"],
                        "tech": r["tech"],
                        "cdn": r["cdn"],
                        "tls_issuer": r["tls_issuer"],
                        "tls_expires": r["tls_expires"],
                        "sources": r["sources"],
                        "first_seen": r["first_seen"],
                        "last_seen": r["last_seen"],
                    }
                    for r in rows
                ],
            }
            return Response(
                json.dumps(payload, indent=2),
                media_type="application/json",
                headers={"Content-Disposition": f'attachment; filename="{root}-subdomains.json"'},
            )
        if fmt == "txt":
            body = "\n".join(r["host"] for r in rows) + "\n"
            return Response(
                body,
                media_type="text/plain",
                headers={"Content-Disposition": f'attachment; filename="{root}-subdomains.txt"'},
            )
        if fmt != "csv":
            raise HTTPException(status_code=400, detail="Format must be csv, json or txt.")
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            [
                "host", "ip", "aaaa", "cname", "status", "title", "server", "tech", "cdn",
                "tls_issuer", "tls_expires", "sources", "first_seen", "last_seen",
            ]
        )
        for r in rows:
            writer.writerow(
                [
                    r["host"],
                    r["a"],
                    r["aaaa"],
                    r["cname"],
                    r["status_code"],
                    r["title"],
                    r["server"],
                    " ".join(r["tech"]),
                    r["cdn"],
                    r["tls_issuer"],
                    time.strftime("%Y-%m-%d", time.gmtime(r["tls_expires"])) if r["tls_expires"] else "",
                    " ".join(r["sources"]),
                    time.strftime("%Y-%m-%d", time.gmtime(r["first_seen"])),
                    time.strftime("%Y-%m-%d", time.gmtime(r["last_seen"])),
                ]
            )
        return Response(
            buffer.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{root}-subdomains.csv"'},
        )

    # ------------------------------------------------------------------ ui
    if Path(config.WEB_DIR).is_dir():
        app.mount("/assets", StaticFiles(directory=Path(config.WEB_DIR) / "assets"), name="assets")

        @app.get("/", include_in_schema=False)
        def index():
            return FileResponse(PUBLIC_HTML, headers={"Cache-Control": "no-cache"})

        @app.get("/d/{domain:path}", include_in_schema=False)
        def domain_page(domain: str):
            return FileResponse(PUBLIC_HTML, headers={"Cache-Control": "no-cache"})

        @app.get("/robots.txt", include_in_schema=False)
        def robots():
            return Response("User-agent: *\nAllow: /\n", media_type="text/plain")

    @app.exception_handler(404)
    async def not_found(request: Request, exc):
        if request.url.path.startswith("/api") or "." in request.url.path.rsplit("/", 1)[-1]:
            return JSONResponse({"detail": getattr(exc, "detail", "Not found")}, status_code=404)
        return FileResponse(PUBLIC_HTML, headers={"Cache-Control": "no-cache"})

    return app


app = create_app()
