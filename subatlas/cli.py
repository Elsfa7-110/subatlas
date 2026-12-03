"""Command line interface: serve the site, run scans, bulk-index and manage keys."""

from __future__ import annotations

import argparse
import csv
import io
import json
import secrets
import sys
import time
from pathlib import Path

from . import __version__, config, sources
from .scanner import Scanner
from .store import Store


def _fmt_ts(value: float | None) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(value)) if value else "—"


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    print(f"SubAtlas {__version__} → http://{args.host}:{args.port}  (db: {config.DB_PATH})")
    uvicorn.run("subatlas.api:app", host=args.host, port=args.port, log_level=args.log_level, reload=args.reload)
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    store = Store(config.DB_PATH)
    scanner = Scanner(store)
    domain = sources.normalize_domain(args.domain)
    print(f"Scanning {domain} …")
    started = time.time()
    snapshot = scanner.scan_sync(domain, args.sources, do_enrich=not args.no_enrich)
    if snapshot["status"] == "error":
        print(f"error: {snapshot['error']}", file=sys.stderr)
        return 1

    row = store.get_domain(domain) or {}
    rows, total = store.list_subdomains(domain, limit=args.limit)
    if args.json:
        print(json.dumps({"domain": domain, "meta": row, "total": total, "rows": rows}, indent=2, default=str))
    else:
        elapsed = time.time() - started
        print(
            f"\n{total} subdomains · {row.get('live_count', 0)} live · "
            f"{row.get('status', '?')} · {elapsed:.1f}s"
        )
        print(f"{'HOST':<48} {'STATUS':<7} {'IP':<16} TITLE")
        for item in rows:
            status = str(item["status_code"] or ("live" if item["http_live"] else "—"))
            ip = (item["a"] or item["cname"] or "—").split(",")[0].strip()
            print(f"{item['host']:<48} {status:<7} {ip:<16} {(item['title'] or '')[:44]}")
        if row.get("source_errors"):
            print("\nSources that failed:")
            for name, error in row["source_errors"].items():
                print(f"  {name}: {error}")
    scanner.pool.shutdown(wait=False)
    return 0


def cmd_index(args: argparse.Namespace) -> int:
    store = Store(config.DB_PATH)
    scanner = Scanner(store, max_workers=1)
    path = Path(args.file)
    if not path.exists():
        print(f"error: {path} not found", file=sys.stderr)
        return 1
    domains = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if not line:
            continue
        try:
            domains.append(sources.normalize_domain(line))
        except ValueError:
            print(f"skip invalid: {line}", file=sys.stderr)
    domains = list(dict.fromkeys(domains))
    if args.limit:
        domains = domains[: args.limit]
    print(f"Indexing {len(domains)} domains into {config.DB_PATH}")
    for position, domain in enumerate(domains, 1):
        if not args.refresh and store.is_fresh(domain, config.CACHE_TTL):
            print(f"[{position}/{len(domains)}] {domain}: fresh, skipped")
            continue
        snapshot = scanner.scan_sync(domain, args.sources, do_enrich=not args.no_enrich)
        stats = store.get_domain(domain) or {}
        state = "ok" if snapshot["status"] == "done" else snapshot["status"]
        print(
            f"[{position}/{len(domains)}] {domain}: {state} · {stats.get('sub_count', 0)} hosts · "
            f"{stats.get('live_count', 0)} live · {snapshot['elapsed']:.1f}s"
        )
        time.sleep(max(0.0, args.sleep))
    scanner.pool.shutdown(wait=False)
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    store = Store(config.DB_PATH)
    data = store.stats()
    print(f"database   {config.DB_PATH}")
    print(f"domains    {data['domains']}")
    print(f"subdomains {data['subdomains']}  ({data['live']} live)")
    print(f"roots      {data['roots']}   ips {data['ips']}   scans {data['scans']}")
    print(f"last seen  {_fmt_ts(data['last_seen'])}")
    print("\nrecent domains:")
    for item in store.domains(limit=15):
        print(
            f"  {item['domain']:<40} {item['sub_count']:>6} hosts  "
            f"{item['live_count']:>5} live  {_fmt_ts(item['last_scan'])}"
        )
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    store = Store(config.DB_PATH)
    domain = sources.normalize_domain(args.domain)
    rows = store.all_rows(domain)
    if not rows:
        print("error: nothing indexed for that domain", file=sys.stderr)
        return 1
    rows.sort(key=lambda r: r["host"])
    if args.format == "json":
        body = json.dumps({"domain": domain, "total": len(rows), "subdomains": [r["host"] for r in rows]}, indent=2)
    elif args.format == "txt":
        body = "\n".join(r["host"] for r in rows) + "\n"
    else:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            ["host", "ip", "cname", "status", "title", "server", "tech", "cdn", "tls_issuer", "tls_expires", "sources"]
        )
        for r in rows:
            writer.writerow(
                [
                    r["host"], r["a"], r["cname"], r["status_code"], r["title"], r["server"],
                    " ".join(r["tech"]), r["cdn"], r["tls_issuer"], r["tls_expires"], " ".join(r["sources"]),
                ]
            )
        body = buffer.getvalue()
    if args.out:
        Path(args.out).write_text(body, encoding="utf-8")
        print(f"wrote {len(rows)} rows to {args.out}")
    else:
        print(body)
    return 0


def cmd_keys(args: argparse.Namespace) -> int:
    store = Store(config.DB_PATH)
    if args.action == "create":
        key = "sa_" + secrets.token_urlsafe(24)
        store.create_key(key, args.label or "unnamed", args.limit)
        print(key)
        print("Store it now — only the first 12 characters are shown later.")
        return 0
    if args.action == "list":
        for item in store.list_keys():
            print(
                f"{item['key']:<20} {item['label']:<24} "
                f"used {item['used_today']}/{item['daily_limit']}  {_fmt_ts(item['last_used'])}"
            )
        return 0
    if args.action == "delete":
        print("deleted" if store.delete_key(args.key) else "not found")
        return 0
    return 1


def cmd_sources(args: argparse.Namespace) -> int:
    for item in sources.source_catalog():
        print(f"{item['id']:<14} {item['name']:<22} {item['description']}  [{item['auth']}]")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="subatlas", description="Open subdomain intelligence — passive discovery + enrichment."
    )
    parser.add_argument("--version", action="version", version=f"subatlas {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("serve", help="run the API and web UI")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--reload", action="store_true")
    p.add_argument("--log-level", default="info")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("scan", help="scan one domain now")
    p.add_argument("domain")
    p.add_argument("--sources", nargs="*", help="source ids (default: every active source)")
    p.add_argument("--no-enrich", action="store_true", help="passive only, skip DNS/HTTP/TLS")
    p.add_argument("--limit", type=int, default=40, help="rows to print")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("index", help="bulk-index domains from a file (one per line)")
    p.add_argument("file")
    p.add_argument("--limit", type=int, default=0)
    p.add_argument("--sleep", type=float, default=1.0, help="pause between domains")
    p.add_argument("--refresh", action="store_true")
    p.add_argument("--sources", nargs="*")
    p.add_argument("--no-enrich", action="store_true")
    p.set_defaults(func=cmd_index)

    p = sub.add_parser("stats", help="database summary")
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("export", help="export an indexed domain")
    p.add_argument("domain")
    p.add_argument("--format", choices=["csv", "json", "txt"], default="csv")
    p.add_argument("--out")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("keys", help="manage API keys")
    p.add_argument("action", choices=["create", "list", "delete"])
    p.add_argument("--label")
    p.add_argument("--limit", type=int, default=5000, help="daily request quota (0 = unlimited)")
    p.add_argument("--key")
    p.set_defaults(func=cmd_keys)

    p = sub.add_parser("sources", help="list passive sources")
    p.set_defaults(func=cmd_sources)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "keys" and args.action == "delete" and not args.key:
        parser.error("keys delete requires --key")
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
