# threaded-subdomain-enum (`subenum`)

[![CI](https://github.com/Ruzen05/threaded-subdomain-enum/actions/workflows/ci.yml/badge.svg)](https://github.com/Ruzen05/threaded-subdomain-enum/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A fast, production-grade **threaded DNS subdomain enumerator** written in Python 3.11+ with pre-scan wildcard DNS detection, optional SSRF-safe HTTP/HTTPS probing, and multi-format reporting (JSON, CSV, Markdown, and XSS-escaped dark-mode HTML).

> [!CAUTION]
> **Authorized Use Only:** This tool is intended strictly for authorized security assessments, defensive asset discovery, and infrastructure verification on domains you own or have explicit written permission to test. Unauthorized active DNS/HTTP reconnaissance against third-party networks may violate applicable laws and acceptable-use policies.

## Architecture

```mermaid
flowchart LR
    A["Domain + Wordlist"] --> B["Wildcard Probe"]
    B --> C["ThreadPool DNS"]
    C --> D["Optional SSRF-Safe HTTP Probe"]
    D --> E["Reports (JSON / CSV / MD / HTML)"]
```

1. **Input Validation & Wordlist Sanitization**: `validate_domain` enforces RFC 1035/1123 hostnames (rejecting schemes, paths, IP literals, wildcards, and malformed labels), while `load_wordlist` strips comments, normalizes labels, and deduplicates entries.
2. **Wildcard DNS Detection**: Before enumerating, `detect_wildcard` queries randomized nonexistent labels (`subenum-wc-<hex>.<domain>`) to fingerprint wildcard `A`, `AAAA`, and `CNAME` records and automatically suppress false-positive hits.
3. **Threaded DNS Engine**: Uses `concurrent.futures.ThreadPoolExecutor` with thread-local `dns.resolver.Resolver` instances resolving `A`, `AAAA`, and `CNAME` records against system or custom nameservers (`--resolvers 1.1.1.1,8.8.8.8`).
4. **SSRF-Safe HTTP/HTTPS Probe**: Optionally probes discovered hosts via `httpx`, blocking private, loopback, link-local, cloud metadata (`169.254.169.254`), and non-global IPs across both initial targets and redirect hops (unless `ALLOW_PRIVATE_TARGETS=true` or `--allow-private`).
5. **Multi-Format Reporting**: Exports structured JSON, CSV, Markdown, and standalone dark-mode HTML reports with strict `html.escape` sanitization.

## Installation

Using [`uv`](https://docs.astral.sh/uv/) (recommended):

```bash
git clone https://github.com/Ruzen05/threaded-subdomain-enum.git
cd threaded-subdomain-enum
uv sync --all-groups
```

Or run directly via `python -m subenum` / `subenum`:

```bash
uv run subenum --help
uv run python -m subenum --help
```

## CLI Usage

### Enumerate Subdomains

```bash
# Basic scan using the built-in curated top-200 wordlist
uv run subenum scan example.com

# Custom wordlist, 64 threads, custom DNS resolvers, and HTTP/HTTPS probing
uv run subenum scan example.com \
  --wordlist samples/subdomains_top200.txt \
  --threads 64 \
  --resolvers 1.1.1.1,8.8.8.8 \
  --http-check \
  --out-json reports/example.json \
  --out-csv reports/example.csv \
  --out-md reports/example.md \
  --out-html reports/example.html
```

### Inspect Built-in Wordlists

```bash
uv run subenum wordlists --preview 20
```

### CLI Options (`subenum scan`)

| Flag | Default | Description |
| --- | --- | --- |
| `--wordlist`, `-w` | Built-in top-200 | Path to custom subdomain wordlist file |
| `--threads`, `-t` | `32` | Number of concurrent DNS/HTTP worker threads (`1..512`) |
| `--resolvers`, `-r` | System default | Comma-separated custom DNS resolver IPs |
| `--http-check` | `false` | Enable SSRF-safe HTTPS/HTTP probing |
| `--timeout` | `3.0` | Per-query DNS timeout in seconds |
| `--http-timeout` | `5.0` | HTTP request timeout in seconds |
| `--wildcard-probes` | `3` | Randomized wildcard probes prior to enumeration |
| `--allow-private` | `false` | Permit HTTP probes to private/loopback IP ranges |
| `--out-json` | `None` | Write JSON report to path |
| `--out-csv` | `None` | Write CSV report to path |
| `--out-md` | `None` | Write Markdown report to path |
| `--out-html` | `None` | Write XSS-escaped dark-mode HTML report to path |

## Environment Configuration

Copy `.env.example` to `.env` to set default values loaded automatically via `python-dotenv`:

```dotenv
SUBENUM_THREADS=32
SUBENUM_DNS_TIMEOUT=3.0
SUBENUM_RESOLVERS=1.1.1.1,8.8.8.8
SUBENUM_HTTP_CHECK=false
SUBENUM_HTTP_TIMEOUT=5.0
SUBENUM_WILDCARD_PROBES=3
ALLOW_PRIVATE_TARGETS=false
```

## Docker

Build and run `subenum` inside a minimal non-root container:

```bash
docker build -t subenum:latest .
docker run --rm subenum:latest --help
docker run --rm -v "$PWD/reports:/home/subenum/reports" subenum:latest \
  scan example.com --http-check --out-html /home/subenum/reports/report.html
```

## Development & CI

Every push and pull request to `main` runs the GitHub Actions workflow (`.github/workflows/ci.yml`) on Python `3.11` and `3.12` using `astral-sh/setup-uv@v5`:

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```

## License

MIT License — see [LICENSE](LICENSE).
