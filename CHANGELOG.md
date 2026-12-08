# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-08

### Added
- Typed configuration (`EnumConfig`) and domain models (`WildcardFingerprint`, `SubdomainFinding`, `EnumReport`).
- Strict RFC 1035/1123 domain validation and wordlist sanitization with a built-in curated top-200 wordlist (`samples/subdomains_top200.txt` and packaged fallback).
- Pre-scan randomized wildcard DNS fingerprinting and false-positive filtering.
- Multi-threaded `ThreadPoolExecutor` DNS resolver for `A`, `AAAA`, and `CNAME` records with custom nameserver support.
- Optional SSRF-safe `httpx` HTTP/HTTPS prober blocking private, loopback, link-local, and metadata IP ranges across initial targets and redirect hops.
- JSON, CSV, Markdown, and XSS-escaped dark-mode HTML report exporters.
- Typer + Rich CLI (`subenum scan`, `subenum wordlists`, `python -m subenum`), Dockerfile, and GitHub Actions CI for Python 3.11 and 3.12.
