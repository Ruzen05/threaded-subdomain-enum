"""Configuration management and environment loading for subenum."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv


def _parse_bool(value: str | None, default: bool = False) -> bool:
    """Parse common truthy/falsy environment strings."""
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int, minimum: int = 1) -> int:
    """Parse a positive integer environment value with safe fallback."""
    if value is None or not value.strip():
        return default
    parsed = int(value.strip())
    if parsed < minimum:
        raise ValueError(f"Expected integer >= {minimum}, got {parsed}")
    return parsed


def _parse_float(value: str | None, default: float, minimum: float = 0.1) -> float:
    """Parse a positive float environment value with safe fallback."""
    if value is None or not value.strip():
        return default
    parsed = float(value.strip())
    if parsed < minimum:
        raise ValueError(f"Expected float >= {minimum}, got {parsed}")
    return parsed


def parse_resolvers(raw: str | list[str] | None) -> list[str]:
    """Validate and normalize a comma-separated list or sequence of resolver IPs."""
    if raw is None:
        return []
    parts = raw.split(",") if isinstance(raw, str) else list(raw)
    cleaned: list[str] = []
    for part in parts:
        candidate = part.strip()
        if not candidate:
            continue
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError as exc:
            raise ValueError(f"Invalid DNS resolver IP address: {candidate!r}") from exc
        normalized = str(ip)
        if normalized not in cleaned:
            cleaned.append(normalized)
    return cleaned


@dataclass(slots=True)
class EnumConfig:
    """Typed runtime configuration for subdomain enumeration and HTTP probing."""

    domain: str
    wordlist_path: Path | None = None
    threads: int = 32
    dns_timeout: float = 3.0
    resolvers: list[str] = field(default_factory=list)
    http_check: bool = False
    http_timeout: float = 5.0
    wildcard_probes: int = 3
    allow_private_targets: bool = False
    user_agent: str = "subenum/0.1 (+https://github.com/Ruzen05/threaded-subdomain-enum)"

    def __post_init__(self) -> None:
        if self.threads < 1 or self.threads > 512:
            raise ValueError("threads must be between 1 and 512")
        if self.dns_timeout <= 0:
            raise ValueError("dns_timeout must be greater than 0")
        if self.http_timeout <= 0:
            raise ValueError("http_timeout must be greater than 0")
        if self.wildcard_probes < 0 or self.wildcard_probes > 10:
            raise ValueError("wildcard_probes must be between 0 and 10")
        self.resolvers = parse_resolvers(self.resolvers)

    @classmethod
    def from_env(
        cls,
        domain: str,
        *,
        wordlist_path: Path | None = None,
        threads: int | None = None,
        dns_timeout: float | None = None,
        resolvers: str | list[str] | None = None,
        http_check: bool | None = None,
        http_timeout: float | None = None,
        wildcard_probes: int | None = None,
        allow_private_targets: bool | None = None,
    ) -> EnumConfig:
        """Build configuration from explicit overrides and `.env`/process environment."""
        load_dotenv(override=False)

        resolved_threads = (
            threads
            if threads is not None
            else _parse_int(os.getenv("SUBENUM_THREADS"), default=32, minimum=1)
        )
        resolved_dns_timeout = (
            dns_timeout
            if dns_timeout is not None
            else _parse_float(os.getenv("SUBENUM_DNS_TIMEOUT"), default=3.0, minimum=0.1)
        )
        resolved_resolvers = (
            parse_resolvers(resolvers)
            if resolvers is not None
            else parse_resolvers(os.getenv("SUBENUM_RESOLVERS"))
        )
        resolved_http_check = (
            http_check
            if http_check is not None
            else _parse_bool(os.getenv("SUBENUM_HTTP_CHECK"), default=False)
        )
        resolved_http_timeout = (
            http_timeout
            if http_timeout is not None
            else _parse_float(os.getenv("SUBENUM_HTTP_TIMEOUT"), default=5.0, minimum=0.1)
        )
        resolved_wildcard_probes = (
            wildcard_probes
            if wildcard_probes is not None
            else _parse_int(os.getenv("SUBENUM_WILDCARD_PROBES"), default=3, minimum=0)
        )
        resolved_allow_private = (
            allow_private_targets
            if allow_private_targets is not None
            else _parse_bool(os.getenv("ALLOW_PRIVATE_TARGETS"), default=False)
        )

        return cls(
            domain=domain,
            wordlist_path=wordlist_path,
            threads=resolved_threads,
            dns_timeout=resolved_dns_timeout,
            resolvers=resolved_resolvers,
            http_check=resolved_http_check,
            http_timeout=resolved_http_timeout,
            wildcard_probes=resolved_wildcard_probes,
            allow_private_targets=resolved_allow_private,
        )
