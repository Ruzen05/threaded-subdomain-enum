"""SSRF-safe HTTP/HTTPS probing service for discovered subdomains."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx

from subenum.config import EnumConfig
from subenum.models import EnumReport, SubdomainFinding

HostResolver = Callable[[str], list[str]]

_MAX_REDIRECTS = 5
_MAX_TITLE_LENGTH = 200
_MAX_BODY_BYTES = 262_144  # 256 KiB cap for title extraction


class SSRFBlockedError(ValueError):
    """Raised when an HTTP probe target resolves to a disallowed IP range."""


class _TitleParser(HTMLParser):
    """Lightweight HTML parser extracting the first <title> element text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_title = False
        self._chunks: list[str] = []
        self._done = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if not self._done and tag.lower() == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        if self._in_title and tag.lower() == "title":
            self._in_title = False
            self._done = True

    def handle_data(self, data: str) -> None:
        if self._in_title and not self._done:
            self._chunks.append(data)

    @property
    def title(self) -> str | None:
        text = " ".join("".join(self._chunks).split())
        if not text:
            return None
        return text[:_MAX_TITLE_LENGTH]


def extract_html_title(html_text: str) -> str | None:
    """Extract and normalize the <title> text from an HTML response body."""
    if not html_text:
        return None
    parser = _TitleParser()
    parser.feed(html_text[:_MAX_BODY_BYTES])
    parser.close()
    return parser.title


def is_ip_allowed(ip_str: str, *, allow_private_targets: bool = False) -> bool:
    """Return True if an IP address is permitted for outbound HTTP probing."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return False

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if allow_private_targets:
        return True

    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def _default_host_resolver(hostname: str) -> list[str]:
    """Resolve a hostname to IP strings via the system resolver."""
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        return []
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            addr = str(sockaddr[0]).split("%", 1)[0]
            if addr not in ips:
                ips.append(addr)
    return ips


def validate_ips_safe(ips: list[str], target: str, *, allow_private_targets: bool) -> None:
    """Raise SSRFBlockedError if any IP in the list is disallowed."""
    for ip_str in ips:
        if not is_ip_allowed(ip_str, allow_private_targets=allow_private_targets):
            raise SSRFBlockedError(
                f"Blocked HTTP probe to {target!r}: disallowed IP address {ip_str}"
            )


def validate_url_target(
    url: str,
    *,
    known_ips: dict[str, list[str]] | None = None,
    allow_private_targets: bool = False,
    host_resolver: HostResolver | None = None,
    skip_system_lookup: bool = False,
) -> None:
    """Validate URL scheme and destination IPs before issuing an HTTP request."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise SSRFBlockedError(f"Unsupported URL scheme {parsed.scheme!r} for {url!r}")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFBlockedError(f"Missing hostname in URL {url!r}")

    if allow_private_targets:
        return

    # Direct IP literal in URL (e.g. http://127.0.0.1 or http://169.254.169.254).
    try:
        ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        pass
    else:
        validate_ips_safe([hostname], hostname, allow_private_targets=False)
        return

    if known_ips and hostname in known_ips and known_ips[hostname]:
        validate_ips_safe(known_ips[hostname], hostname, allow_private_targets=False)
        return

    if host_resolver is not None:
        resolved = host_resolver(hostname)
        validate_ips_safe(resolved, hostname, allow_private_targets=False)
        return

    if not skip_system_lookup:
        resolved = _default_host_resolver(hostname)
        validate_ips_safe(resolved, hostname, allow_private_targets=False)


def _probe_url_with_safe_redirects(
    client: httpx.Client,
    start_url: str,
    *,
    known_ips: dict[str, list[str]],
    allow_private_targets: bool,
    host_resolver: HostResolver | None,
    skip_system_lookup: bool,
) -> tuple[httpx.Response, list[str]]:
    """Follow HTTP redirects manually while validating every hop against SSRF rules."""
    current_url = start_url
    redirect_chain: list[str] = []

    for _ in range(_MAX_REDIRECTS + 1):
        validate_url_target(
            current_url,
            known_ips=known_ips,
            allow_private_targets=allow_private_targets,
            host_resolver=host_resolver,
            skip_system_lookup=skip_system_lookup,
        )
        response = client.get(current_url, follow_redirects=False)
        if response.is_redirect and "location" in response.headers:
            next_url = urljoin(str(response.url), response.headers["location"])
            redirect_chain.append(next_url)
            current_url = next_url
            continue
        return response, redirect_chain

    raise httpx.TooManyRedirects(f"Exceeded {_MAX_REDIRECTS} redirects for {start_url}")


def probe_subdomain(
    finding: SubdomainFinding,
    config: EnumConfig,
    *,
    transport: httpx.BaseTransport | None = None,
    host_resolver: HostResolver | None = None,
) -> SubdomainFinding:
    """Probe a single discovered subdomain over HTTPS with HTTP fallback."""
    known_ips: dict[str, list[str]] = {}
    if finding.all_ips:
        known_ips[finding.fqdn.lower()] = finding.all_ips

    skip_system_lookup = transport is not None and host_resolver is None

    try:
        validate_ips_safe(
            finding.all_ips,
            finding.fqdn,
            allow_private_targets=config.allow_private_targets,
        )
        if not finding.all_ips and not config.allow_private_targets:
            resolver = host_resolver or (None if skip_system_lookup else _default_host_resolver)
            if resolver is not None:
                resolved = resolver(finding.fqdn)
                validate_ips_safe(
                    resolved,
                    finding.fqdn,
                    allow_private_targets=config.allow_private_targets,
                )
                if resolved:
                    known_ips[finding.fqdn.lower()] = resolved
    except SSRFBlockedError as exc:
        finding.http_error = str(exc)
        return finding

    headers = {"User-Agent": config.user_agent}
    client_kwargs: dict[str, object] = {
        "timeout": config.http_timeout,
        "headers": headers,
        "follow_redirects": False,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    last_error: str | None = None
    with httpx.Client(**client_kwargs) as client:  # type: ignore[arg-type]
        for scheme in ("https", "http"):
            start_url = f"{scheme}://{finding.fqdn}"
            try:
                response, redirects = _probe_url_with_safe_redirects(
                    client,
                    start_url,
                    known_ips=known_ips,
                    allow_private_targets=config.allow_private_targets,
                    host_resolver=host_resolver,
                    skip_system_lookup=skip_system_lookup,
                )
            except SSRFBlockedError as exc:
                finding.http_error = str(exc)
                return finding
            except httpx.HTTPError as exc:
                last_error = f"{scheme}: {exc}"
                continue

            finding.http_status = response.status_code
            finding.http_url = str(response.url)
            finding.http_server = response.headers.get("server")
            finding.redirect_chain = redirects
            finding.http_error = None

            content_type = response.headers.get("content-type", "").lower()
            if "html" in content_type or "<title" in response.text[:4096].lower():
                finding.http_title = extract_html_title(response.text)
            return finding

    finding.http_error = last_error
    return finding


def probe_findings(
    report: EnumReport,
    config: EnumConfig,
    *,
    transport: httpx.BaseTransport | None = None,
    host_resolver: HostResolver | None = None,
    progress_callback: Callable[[int, int], None] | None = None,
) -> EnumReport:
    """Concurrently run SSRF-safe HTTP/HTTPS probes across all active findings."""
    report.http_checked = True
    total = len(report.findings)
    if total == 0:
        return report

    worker_count = min(config.threads, total)
    completed = 0
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = [
            executor.submit(
                probe_subdomain,
                finding,
                config,
                transport=transport,
                host_resolver=host_resolver,
            )
            for finding in report.findings
        ]
        for future in as_completed(futures):
            completed += 1
            future.result()
            if progress_callback is not None:
                progress_callback(completed, total)

    return report
