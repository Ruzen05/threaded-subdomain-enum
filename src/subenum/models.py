"""Typed domain models for DNS enumeration, wildcard detection, and reporting."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(slots=True)
class WildcardFingerprint:
    """Fingerprint of wildcard DNS responses detected before enumeration."""

    detected: bool = False
    probe_fqdns: list[str] = field(default_factory=list)
    wildcard_ips: list[str] = field(default_factory=list)
    wildcard_cnames: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the wildcard fingerprint to a JSON-compatible dictionary."""
        return asdict(self)


@dataclass(slots=True)
class SubdomainFinding:
    """Resolved DNS and optional HTTP metadata for a discovered subdomain."""

    fqdn: str
    a_records: list[str] = field(default_factory=list)
    aaaa_records: list[str] = field(default_factory=list)
    cname_records: list[str] = field(default_factory=list)
    http_status: int | None = None
    http_title: str | None = None
    is_wildcard_filtered: bool = False
    http_url: str | None = None
    http_server: str | None = None
    redirect_chain: list[str] = field(default_factory=list)
    http_error: str | None = None

    @property
    def all_ips(self) -> list[str]:
        """Return combined IPv4 and IPv6 addresses in deterministic order."""
        return [*self.a_records, *self.aaaa_records]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding to a JSON-compatible dictionary."""
        return asdict(self)


@dataclass(slots=True)
class EnumReport:
    """Complete result of a subdomain enumeration and optional HTTP probe run."""

    target_domain: str
    started_at: datetime
    completed_at: datetime
    duration_seconds: float
    wordlist_size: int
    threads: int
    resolvers: list[str] = field(default_factory=list)
    wildcard_fingerprint: WildcardFingerprint = field(default_factory=WildcardFingerprint)
    findings: list[SubdomainFinding] = field(default_factory=list)
    filtered_findings: list[SubdomainFinding] = field(default_factory=list)
    filtered_count: int = 0
    http_checked: bool = False

    @classmethod
    def utc_now(cls) -> datetime:
        """Return current timezone-aware UTC timestamp."""
        return datetime.now(UTC)

    @property
    def total_discovered(self) -> int:
        """Return count of non-wildcard active subdomains."""
        return len(self.findings)

    @property
    def http_reachable_count(self) -> int:
        """Return count of findings with a captured HTTP status code."""
        return sum(1 for item in self.findings if item.http_status is not None)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full enumeration report to a JSON-compatible dictionary."""
        return {
            "target_domain": self.target_domain,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "duration_seconds": round(self.duration_seconds, 3),
            "wordlist_size": self.wordlist_size,
            "threads": self.threads,
            "resolvers": list(self.resolvers),
            "http_checked": self.http_checked,
            "summary": {
                "discovered": self.total_discovered,
                "wildcard_filtered": self.filtered_count,
                "http_reachable": self.http_reachable_count,
            },
            "wildcard_fingerprint": self.wildcard_fingerprint.to_dict(),
            "findings": [item.to_dict() for item in self.findings],
        }
