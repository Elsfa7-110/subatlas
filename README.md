# SubAtlas

**Open subdomain intelligence — every host, with the evidence to go with it.**

[![CI](https://github.com/Elsfa7-110/subatlas/actions/workflows/ci.yml/badge.svg)](https://github.com/Elsfa7-110/subatlas/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-3ff0a5.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-58d5ff.svg)](https://www.python.org/)

SubAtlas queries every keyless public passive source it knows — nineteen of them —
in parallel, merges and deduplicates the results, then enriches every host with
live DNS, HTTP and TLS data. Add a free API key and ten more sources (Chaos, OTX,
VirusTotal, Shodan, FullHunt, BinaryEdge, LeakIX, Netlas, C99, Hunter.how) join the
scan automatically. It ships with a JSON API, a dark
web UI, CSV/JSON/TXT export and a SQLite index that grows as you scan.

one request, every known subdomain for a root domain, with provenance.

![SubAtlas — every subdomain, charted](docs/home.png)

---

## What you get

| Signal | Source |
| --- | --- |
| Hostnames + which of 19+ sources reported each one | CT logs, passive DNS, urlscan, Wayback, Common Crawl, RapidDNS, Anubis… |
| `A`, `AAAA`, `CNAME` records | live DNS resolution |
| HTTP status, final URL after redirects, page title | live HTTPS/HTTP probe |
| `Server` header, detected stack (WordPress, Next.js, Rails, Shopify…) | response headers + markup |
| CDN attribution (Cloudflare, Fastly, CloudFront, Akamai, Vercel…) | headers + CNAME suffixes |
| TLS issuer, expiry, trusted or not | TLS handshake |
| `MX`, `NS`, `TXT` for the root domain | DNS |
| First seen / last seen per host | local index, persists between scans |

Four enrichment layers, per-host provenance, honest "unresolved" status instead of
silently dropping dead names.

![SubAtlas results view](docs/screenshot.png)

---

## Quick start

```bash
git clone https://github.com/Elsfa7-110/subatlas.git
cd subatlas

python -m venv .venv && source .venv/bin/activate
pip install -e .

subatlas serve                 # http://127.0.0.1:8000
```

Or with Docker:

```bash
docker compose up --build      # http://127.0.0.1:8000
```

No account and no key needed: the nineteen keyless sources are queried by default.
Eight more activate automatically when their free-tier key is present:

| Variable | Source | Free tier |
| --- | --- | --- |
| `OTX_API_KEY` | AlienVault OTX passive DNS | free account |
| `CHAOS_API_KEY` | ProjectDiscovery Chaos dataset | free account |
| `VT_API_KEY` | VirusTotal subdomains | 500 requests/day |
| `SHODAN_API_KEY` | Shodan domain DNS index | limited free plan |
| `FULLHUNT_API_KEY` | FullHunt attack surface | free tier |
| `BINARYEDGE_API_KEY` | BinaryEdge internet scans | 250 requests/month |
| `LEAKIX_API_KEY` | LeakIX exposure index | free tier |
| `NETLAS_API_KEY` | Netlas internet scans | 50 requests/day |
| `C99_API_KEY` | C99 subdomain finder | 100 requests/day |
| `HUNTERHOW_API_KEY` | Hunter.how search | 50 requests/month |

```bash
export CHAOS_API_KEY=... VT_API_KEY=...
subatlas scan tesla.com        # 29 sources this time
```

`CERTSPOTTER_API_KEY` is also optional and only raises that source's rate limit.
`subatlas sources` shows which sources are active on your instance.

### CLI

```bash
subatlas scan tesla.com                 # scan once, print a table
subatlas scan tesla.com --no-enrich     # passive only, much faster
subatlas index seeds.txt                # bulk-index a list, builds the dataset
subatlas export tesla.com --format csv  # dump the index
subatlas stats                          # what is in the database
subatlas sources                        # list passive sources
subatlas keys create --label ci --limit 10000
```

---

## API

Public JSON, no key required. Interactive reference at `/api/docs`.

```bash
# Queue a scan (or get the cached result if it is fresh)
curl -s -X POST localhost:8000/api/scan \
  -H 'content-type: application/json' \
  -d '{"domain":"tesla.com"}'

# Poll the job
curl -s localhost:8000/api/jobs/<job_id> | jq '.phase, .progress.hosts'

# Fetch the records
curl -s "localhost:8000/api/domain/tesla.com?live=true&limit=50" | jq '.rows[] | {host, status_code, title}'
```

```json
{
  "domain": "tesla.com",
  "meta": {
    "status": "ok",
    "indexed_at": 1796330577.53,
    "sources_ok": ["crtsh", "hackertarget", "urlscan", "wayback"],
    "source_errors": {},
    "apex": {"mx": ["10 mx.tesla.com."], "ns": ["ns1.tesla.com."], "txt": []}
  },
  "summary": {"subdomains": 4521, "live": 812, "resolved": 1904, "enriched": 400},
  "total": 4521,
  "page": 1,
  "pages": 91,
  "rows": [
    {
      "host": "api.tesla.com",
      "a": "23.62.104.69",
      "cname": null,
      "http_live": true,
      "status_code": 200,
      "title": "Tesla API",
      "server": "AkamaiGHost",
      "tech": ["Akamai"],
      "cdn": "Akamai",
      "tls_issuer": "DigiCert Inc",
      "tls_expires": 1813000000.0,
      "tls_days": 187,
      "sources": ["crtsh", "hackertarget", "urlscan"],
      "first_seen": 1796300000.0,
      "last_seen": 1796330577.5
    }
  ]
}
```

| Endpoint | Purpose |
| --- | --- |
| `POST /api/scan` | Queue a scan, or return the cached index if fresher than `SUBATLAS_CACHE_TTL` |
| `GET /api/jobs/{id}` | Live progress: sources settled, hosts found, enrichment done |
| `GET /api/domain/{domain}` | Paged hosts; filters `q`, `live`, `sort`, `page`, `limit` |
| `GET /api/search?q=` | Search every indexed host |
| `GET /api/export/{domain}.{csv,json,txt}` | Full export, no pagination |
| `GET /api/domains`, `/api/stats`, `/api/sources`, `/api/health` | Index metadata |

Rate limits are per client IP (default 120 requests/min, 30 scans/hour) and can be
raised with a key from `subatlas keys create`, sent as `X-API-Key`.

---

## How it works

```
                    ┌──────────── 19 passive sources, queried in parallel ────────────┐
  root domain ──────▶ crt.sh · CT Logs · HackerTarget · Cert Spotter · urlscan ·      │
                    │ Wayback · Arquivo.pt · RapidDNS · Mnemonic · Common Crawl ·      │
                    │ subdomain.center · Anubis · DNSDumpster · Hudson Rock · crt.name│
                    │ · scanmalware · DNSRift · InternetDB · root-page crawl           │
                    │ + optional: OTX · Chaos · VirusTotal · Shodan · FullHunt ·      │
                    │   BinaryEdge · LeakIX · Netlas · C99 · Hunter.how               │
                    └───────────────────────────────┬────────────────────────────────┘
                                                    │ dedupe, scope-filter, merge provenance
                                                    ▼
                              ┌─────────────────────────────────────┐
                              │ rank hosts: corroboration → intent  │
                              │ → shortest label                    │
                              └────────────────┬────────────────────┘
                                               ▼
                    DNS (A/AAAA/CNAME) → HTTP probe → TLS handshake → CDN/stack
                                               ▼
                          SQLite index (first_seen / last_seen per host)
                                               ▼
                                JSON API · web UI · CSV/JSON/TXT
```

Design decisions worth knowing:

- **Nothing is brute-forced.** Results are what public data already knows about,
  so a scan is passive reconnaissance and finishes in seconds, not hours.
- **Failures are per source.** A dead upstream is reported in `meta.source_errors`
  and never aborts the scan.
- **Enrichment is ranked and capped** (`SUBATLAS_MAX_ENRICH`, default 400) so a
  domain with 20k hosts still returns in reasonable time. The next scan enriches
  hosts that have never been probed, so repeated runs progressively cover the
  whole domain.
- **Private address space is never probed.** Hosts resolving to RFC1918, loopback,
  link-local or metadata addresses are stored but skipped, which closes the
  obvious SSRF hole in a service that fetches arbitrary hostnames.
- **One noisy source cannot bury the real names.** Hosts are ranked by source
  corroboration, then by how meaningful the label is (`www`, `api`, `admin`,
  `staging`…), then by length. The ranking decides what is stored (cap
  `SUBATLAS_MAX_HOSTS`) and what gets probed first.
- **The index is yours.** One SQLite file. No external queue, no managed database.

---

## Configuration

Every setting is an environment variable (see `.env.example`):

| Variable | Default | Meaning |
| --- | --- | --- |
| `SUBATLAS_DATA` | `./data` | Directory for the SQLite database |
| `SUBATLAS_CACHE_TTL` | `21600` | Seconds before a cached domain is considered stale (`0` = always rescan) |
| `SUBATLAS_SOURCE_TIMEOUT` | `25` | Per-source network budget |
| `SUBATLAS_MAX_ENRICH` | `400` | Hosts probed with DNS/HTTP/TLS per scan |
| `SUBATLAS_MAX_HOSTS` | `20000` | Safety cap on hosts stored per scan |
| `SUBATLAS_ENRICH_DEADLINE` | `150` | Wall-clock budget for enrichment |
| `SUBATLAS_RATE_LIMIT` | `120` | Requests per minute per IP |
| `SUBATLAS_SCAN_LIMIT` | `30` | Scans per hour per IP |
| `SUBATLAS_TRUST_PROXY` | `0` | Set to `1` **only** behind a proxy you control |

The rates/limits are in-process, so run one worker per instance or move the
limiter to your edge proxy when you scale out.

---

## Deploy

**Any small VPS** works: 1 vCPU / 1 GB RAM and a few hundred MB of disk is enough
for a personal instance.

```bash
docker compose up -d --build
# put Caddy or nginx in front for TLS
```

Caddy example:

```
subatlas.example.com {
    reverse_proxy 127.0.0.1:8000
}
```

Set `SUBATLAS_TRUST_PROXY=1` so client IPs and rate limits come from
`X-Forwarded-For`. For a zero-open-port setup, `cloudflared tunnel` pointing at
`http://localhost:8000` is a good fit.

If you want a browsable dataset from day one, bulk-index the seed list overnight:

```bash
subatlas index seeds.txt --sleep 2
```

---

## Development

```bash
pip install -e ".[dev]"
ruff check .
pytest              # 43 tests, no network required
```

Layout:

```
subatlas/
  api.py        FastAPI routes, rate limit, static UI
  scanner.py    job orchestration + host ranking
  sources.py    passive collectors (progress events)
  enrich.py     DNS / HTTP / TLS / CDN fingerprinting
  store.py      SQLite schema and queries
  cli.py        serve · scan · index · export · keys · stats
  vendor/       vendored SefoFinder source engine (MIT)
web/
  index.html    single page, no build step
  assets/       app.js · style.css · favicon
tests/          store, API, enrichment, scanner
```

---

## Responsible use

SubAtlas only reads public data and then makes ordinary HTTP requests to hostnames
that are already published. That is still active traffic: only scan domains you
own or are authorised to assess, respect program scope, and keep the default rate
limits in place on a public instance. The vendored source engine and every
upstream service have their own terms — read them before heavy use.

---

## Credits

- Passive-source engine vendored from [SefoFinder](https://github.com/Elsfa7-110/SefoFinder) (MIT).
- Data from Certificate Transparency, urlscan.io, the Internet Archive, Common Crawl,
  RapidDNS, Mnemonic, AnubisDB, HackerTarget, Cert Spotter, DNSDumpster, Hudson Rock,
  Arquivo.pt, subdomain.center, crt.name, scanmalware.com, ctlogs.dev, DNSRift and
  Shodan InternetDB, plus optional AlienVault OTX, ProjectDiscovery Chaos,
  VirusTotal, Shodan, FullHunt, BinaryEdge, LeakIX, Netlas, C99 and Hunter.how.
- Built by [Ahmed Salah Abdalhfaz (Elsfa7-110)](https://github.com/Elsfa7-110).

## License

MIT — see [LICENSE](LICENSE). Third-party attribution in [NOTICE.md](NOTICE.md).
