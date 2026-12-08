"""Threaded DNS subdomain enumeration engine with wildcard detection."""

from __future__ import annotations

import ipaddress
import re
import secrets
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from importlib import resources
from pathlib import Path

import dns.exception
import dns.name
import dns.resolver

from subenum.config import EnumConfig
from subenum.models import EnumReport, SubdomainFinding, WildcardFingerprint

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_MAX_FQDN_LENGTH = 253

ResolverFactory = Callable[[], dns.resolver.Resolver]
ProgressCallback = Callable[[int, int], None]


def validate_domain(domain: str) -> str:
    """Validate and normalize a target root domain name according to RFC 1035/1123."""
    if not isinstance(domain, str):
        raise ValueError("Domain must be a string.")

    cleaned = domain.strip().rstrip(".").lower()
    if not cleaned:
        raise ValueError("Domain must not be empty.")
    if len(cleaned) > _MAX_FQDN_LENGTH:
        raise ValueError(f"Domain exceeds maximum length of {_MAX_FQDN_LENGTH} characters.")
    if any(token in cleaned for token in ("://", "/", "?", "#", "@", ":", "*", " ")):
        raise ValueError(f"Invalid domain format (unexpected URL/wildcard tokens): {domain!r}")

    # Reject raw IPv4/IPv6 literals.
    try:
        ipaddress.ip_address(cleaned.strip("[]"))
    except ValueError:
        pass
    else:
        raise ValueError(f"Target must be a domain name, not an IP address: {domain!r}")

    labels = cleaned.split(".")
    if len(labels) < 2:
        raise ValueError(f"Domain must contain at least two labels (e.g., example.com): {domain!r}")

    for label in labels:
        if not _LABEL_RE.fullmatch(label):
            raise ValueError(f"Invalid DNS label {label!r} in domain {domain!r}")

    if labels[-1].isdigit():
        raise ValueError(f"Top-level domain must not be purely numeric: {domain!r}")

    return cleaned


def sanitize_subdomain_label(raw_entry: str) -> str | None:
    """Normalize and validate a candidate subdomain prefix; return None if invalid."""
    stripped = raw_entry.strip()
    if not stripped or stripped.startswith("#"):
        return None

    # Support inline comments separated by whitespace + '#'.
    candidate = stripped.split("#", 1)[0].strip().strip(".").lower()
    if not candidate or len(candidate) > 200:
        return None
    if any(ch.isspace() for ch in candidate):
        return None
    if any(token in candidate for token in ("://", "/", "?", "#", "@", ":", "*")):
        return None

    segments = candidate.split(".")
    for segment in segments:
        if not _LABEL_RE.fullmatch(segment):
            return None

    return ".".join(segments)


def get_builtin_wordlist_path() -> Path | None:
    """Return the path to the repo sample wordlist if present on disk."""
    repo_sample = Path(__file__).resolve().parents[3] / "samples" / "subdomains_top200.txt"
    if repo_sample.is_file():
        return repo_sample
    return None


def _read_default_wordlist_text() -> str:
    """Load the packaged top-200 wordlist, falling back to samples/ if needed."""
    try:
        resource = resources.files("subenum.data").joinpath("subdomains_top200.txt")
        if resource.is_file():
            return resource.read_text(encoding="utf-8")
    except (FileNotFoundError, ModuleNotFoundError):
        pass

    fallback = get_builtin_wordlist_path()
    if fallback is not None:
        return fallback.read_text(encoding="utf-8")

    raise FileNotFoundError("Built-in subdomain wordlist could not be located.")


def load_wordlist(path: Path | str | None = None) -> list[str]:
    """Load, sanitize, and deduplicate subdomain labels from a file or built-in list."""
    if path is not None:
        wordlist_path = Path(path)
        if not wordlist_path.is_file():
            raise FileNotFoundError(f"Wordlist file not found: {wordlist_path}")
        raw_text = wordlist_path.read_text(encoding="utf-8")
    else:
        raw_text = _read_default_wordlist_text()

    seen: set[str] = set()
    labels: list[str] = []
    for line in raw_text.splitlines():
        normalized = sanitize_subdomain_label(line)
        if normalized is None or normalized in seen:
            continue
        seen.add(normalized)
        labels.append(normalized)
    return labels


def build_resolver(
    nameservers: Sequence[str] | None = None,
    timeout: float = 3.0,
) -> dns.resolver.Resolver:
    """Create a configured dnspython Resolver instance for a worker thread."""
    resolver = dns.resolver.Resolver(configure=not bool(nameservers))
    resolver.timeout = timeout
    resolver.lifetime = timeout
    if nameservers:
        resolver.nameservers = list(nameservers)
    return resolver


def _query_record_type(
    resolver: dns.resolver.Resolver,
    fqdn: str,
    rdtype: str,
) -> list[str]:
    """Query a single DNS record type and return normalized string values."""
    try:
        answer = resolver.resolve(fqdn, rdtype)
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        dns.name.EmptyLabel,
    ):
        return []
    except dns.exception.DNSException:
        return []

    values: list[str] = []
    for rdata in answer:
        if rdtype in {"A", "AAAA"}:
            addr = getattr(rdata, "address", None) or rdata.to_text()
            normalized = addr.strip()
        elif rdtype == "CNAME":
            target = getattr(rdata, "target", None)
            text = target.to_text() if target is not None else rdata.to_text()
            normalized = text.rstrip(".").lower()
        else:
            normalized = rdata.to_text().strip()

        if normalized and normalized not in values:
            values.append(normalized)
    return values


def resolve_fqdn_records(
    resolver: dns.resolver.Resolver,
    fqdn: str,
) -> tuple[list[str], list[str], list[str]]:
    """Resolve A, AAAA, and CNAME records for a fully qualified domain name."""
    a_records = _query_record_type(resolver, fqdn, "A")
    aaaa_records = _query_record_type(resolver, fqdn, "AAAA")
    cname_records = _query_record_type(resolver, fqdn, "CNAME")
    return a_records, aaaa_records, cname_records


def detect_wildcard(
    domain: str,
    *,
    resolvers: Sequence[str] | None = None,
    timeout: float = 3.0,
    probe_count: int = 3,
    resolver_factory: ResolverFactory | None = None,
) -> WildcardFingerprint:
    """Probe randomized nonexistent labels to fingerprint wildcard DNS behavior."""
    normalized_domain = validate_domain(domain)
    if probe_count <= 0:
        return WildcardFingerprint(detected=False)

    resolver = (
        resolver_factory()
        if resolver_factory is not None
        else build_resolver(nameservers=resolvers, timeout=timeout)
    )

    probe_fqdns: list[str] = []
    wildcard_ips: set[str] = set()
    wildcard_cnames: set[str] = set()

    for _ in range(probe_count):
        random_label = f"subenum-wc-{secrets.token_hex(6)}"
        probe_fqdn = f"{random_label}.{normalized_domain}"
        probe_fqdns.append(probe_fqdn)
        a_records, aaaa_records, cname_records = resolve_fqdn_records(resolver, probe_fqdn)
        wildcard_ips.update(a_records)
        wildcard_ips.update(aaaa_records)
        wildcard_cnames.update(cname_records)

    detected = bool(wildcard_ips or wildcard_cnames)
    return WildcardFingerprint(
        detected=detected,
        probe_fqdns=probe_fqdns,
        wildcard_ips=sorted(wildcard_ips),
        wildcard_cnames=sorted(wildcard_cnames),
    )


def is_wildcard_match(
    a_records: Sequence[str],
    aaaa_records: Sequence[str],
    cname_records: Sequence[str],
    fingerprint: WildcardFingerprint,
) -> bool:
    """Return True when every resolved record matches the detected wildcard fingerprint."""
    if not fingerprint.detected:
        return False

    ips = [*a_records, *aaaa_records]
    cnames = list(cname_records)
    if not ips and not cnames:
        return False

    wildcard_ip_set = set(fingerprint.wildcard_ips)
    wildcard_cname_set = set(fingerprint.wildcard_cnames)

    if ips:
        ips_match = bool(wildcard_ip_set) and all(ip in wildcard_ip_set for ip in ips)
        if not ips_match:
            return False
        if cnames and wildcard_cname_set:
            return all(cname in wildcard_cname_set for cname in cnames)
        return True

    return bool(wildcard_cname_set) and all(cname in wildcard_cname_set for cname in cnames)


def enumerate_subdomains(
    config: EnumConfig,
    *,
    labels: Sequence[str] | None = None,
    resolver_factory: ResolverFactory | None = None,
    progress_callback: ProgressCallback | None = None,
) -> EnumReport:
    """Enumerate subdomains concurrently using a thread pool with wildcard filtering."""
    target_domain = validate_domain(config.domain)
    wordlist = list(labels) if labels is not None else load_wordlist(config.wordlist_path)

    started_at = EnumReport.utc_now()
    start_perf = time.perf_counter()

    fingerprint = detect_wildcard(
        target_domain,
        resolvers=config.resolvers,
        timeout=config.dns_timeout,
        probe_count=config.wildcard_probes,
        resolver_factory=resolver_factory,
    )

    thread_local = threading.local()

    def _get_thread_resolver() -> dns.resolver.Resolver:
        resolver = getattr(thread_local, "resolver", None)
        if resolver is None:
            resolver = (
                resolver_factory()
                if resolver_factory is not None
                else build_resolver(nameservers=config.resolvers, timeout=config.dns_timeout)
            )
            thread_local.resolver = resolver
        return resolver

    def _resolve_candidate(label: str) -> SubdomainFinding | None:
        fqdn = f"{label}.{target_domain}"
        if len(fqdn) > _MAX_FQDN_LENGTH:
            return None
        resolver = _get_thread_resolver()
        a_records, aaaa_records, cname_records = resolve_fqdn_records(resolver, fqdn)
        if not a_records and not aaaa_records and not cname_records:
            return None

        wildcard_filtered = is_wildcard_match(a_records, aaaa_records, cname_records, fingerprint)
        return SubdomainFinding(
            fqdn=fqdn,
            a_records=sorted(a_records),
            aaaa_records=sorted(aaaa_records),
            cname_records=sorted(cname_records),
            is_wildcard_filtered=wildcard_filtered,
        )

    findings: list[SubdomainFinding] = []
    filtered_findings: list[SubdomainFinding] = []
    total = len(wordlist)
    completed = 0

    if total > 0:
        worker_count = min(config.threads, total)
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            futures = [executor.submit(_resolve_candidate, label) for label in wordlist]
            for future in as_completed(futures):
                completed += 1
                result = future.result()
                if result is not None:
                    if result.is_wildcard_filtered:
                        filtered_findings.append(result)
                    else:
                        findings.append(result)
                if progress_callback is not None:
                    progress_callback(completed, total)

    findings.sort(key=lambda item: item.fqdn)
    filtered_findings.sort(key=lambda item: item.fqdn)

    completed_at = EnumReport.utc_now()
    duration = time.perf_counter() - start_perf

    return EnumReport(
        target_domain=target_domain,
        started_at=started_at,
        completed_at=completed_at,
        duration_seconds=duration,
        wordlist_size=total,
        threads=config.threads,
        resolvers=list(config.resolvers),
        wildcard_fingerprint=fingerprint,
        findings=findings,
        filtered_findings=filtered_findings,
        filtered_count=len(filtered_findings),
        http_checked=False,
    )
