"""Unit tests for domain validation, wordlist loading, wildcard detection, and threaded DNS."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path

import dns.exception
import dns.resolver
import pytest

from subenum.config import EnumConfig, parse_resolvers
from subenum.models import WildcardFingerprint
from subenum.services.dns_engine import (
    build_resolver,
    detect_wildcard,
    enumerate_subdomains,
    is_wildcard_match,
    load_wordlist,
    sanitize_subdomain_label,
    validate_domain,
)


@dataclass
class _FakeRdata:
    value: str
    is_cname: bool = False

    @property
    def address(self) -> str:
        return self.value

    @property
    def target(self) -> _FakeTarget:
        return _FakeTarget(self.value)

    def to_text(self) -> str:
        return self.value


@dataclass
class _FakeTarget:
    value: str

    def to_text(self) -> str:
        return self.value


class _FakeResolver:
    """Thread-safe fake dnspython Resolver for deterministic DNS tests."""

    def __init__(
        self, records: dict[tuple[str, str], list[str]], wildcard_ips: list[str] | None = None
    ) -> None:
        self._records = records
        self._wildcard_ips = wildcard_ips or []
        self.thread_id = threading.get_ident()

    def resolve(self, fqdn: str, rdtype: str) -> list[_FakeRdata]:
        key = (fqdn.lower(), rdtype.upper())
        if key in self._records:
            vals = self._records[key]
            if not vals:
                raise dns.resolver.NoAnswer()
            return [_FakeRdata(v, is_cname=(rdtype.upper() == "CNAME")) for v in vals]

        if fqdn.lower().startswith("subenum-wc-") and rdtype.upper() == "A" and self._wildcard_ips:
            return [_FakeRdata(ip) for ip in self._wildcard_ips]

        raise dns.resolver.NXDOMAIN()


class TestDomainValidation:
    def test_valid_domains_normalized(self) -> None:
        assert validate_domain("Example.COM.") == "example.com"
        assert validate_domain("  sub.domain-1.co.uk ") == "sub.domain-1.co.uk"

    @pytest.mark.parametrize(
        "bad_domain",
        [
            "",
            "   ",
            "localhost",
            "https://example.com",
            "example.com/path",
            "example.com:8080",
            "*.example.com",
            "-bad.example.com",
            "bad-.example.com",
            "192.168.1.1",
            "2001:db8::1",
            "example.123",
            "a" * 64 + ".com",
            ("a." * 130) + "com",
        ],
    )
    def test_invalid_domains_rejected(self, bad_domain: str) -> None:
        with pytest.raises(ValueError):
            validate_domain(bad_domain)


class TestWordlistSanitization:
    def test_sanitize_subdomain_label(self) -> None:
        assert sanitize_subdomain_label("  API  ") == "api"
        assert sanitize_subdomain_label(".staging.v1.") == "staging.v1"
        assert sanitize_subdomain_label("dev # inline comment") == "dev"
        assert sanitize_subdomain_label("# full comment") is None
        assert sanitize_subdomain_label("") is None
        assert sanitize_subdomain_label("bad!label") is None
        assert sanitize_subdomain_label("-leading") is None
        assert sanitize_subdomain_label("trailing-") is None
        assert sanitize_subdomain_label("http://api") is None
        assert sanitize_subdomain_label("*.wild") is None

    def test_load_custom_wordlist_sanitizes_and_deduplicates(self, tmp_path: Path) -> None:
        wl_file = tmp_path / "words.txt"
        wl_file.write_text(
            "# header comment\n\n  WWW \napi\nwww\nbad!entry\nv1.api # nested\n-invalid\n",
            encoding="utf-8",
        )
        labels = load_wordlist(wl_file)
        assert labels == ["www", "api", "v1.api"]

    def test_load_builtin_wordlist(self) -> None:
        labels = load_wordlist(None)
        assert len(labels) >= 150
        assert "www" in labels
        assert "api" in labels

    def test_missing_wordlist_raises(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            load_wordlist(tmp_path / "does-not-exist.txt")


class TestWildcardAndThreadedEnumeration:
    def test_parse_and_build_custom_resolvers(self) -> None:
        resolvers = parse_resolvers("1.1.1.1, 8.8.8.8, 1.1.1.1")
        assert resolvers == ["1.1.1.1", "8.8.8.8"]
        res = build_resolver(nameservers=resolvers, timeout=2.5)
        assert list(res.nameservers) == ["1.1.1.1", "8.8.8.8"]
        assert res.timeout == 2.5

    def test_invalid_resolver_raises(self) -> None:
        with pytest.raises(ValueError):
            parse_resolvers("not-an-ip")

    def test_wildcard_detection_and_filtering(self) -> None:
        records = {
            ("api.example.com", "A"): ["93.184.216.34"],
            ("api.example.com", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"],
            ("blog.example.com", "CNAME"): ["blog-host.cdn.example.net."],
            ("ghost.example.com", "A"): ["203.0.113.99"],
            ("hybrid.example.com", "A"): ["203.0.113.99", "93.184.216.50"],
        }

        def factory() -> _FakeResolver:
            return _FakeResolver(records, wildcard_ips=["203.0.113.99"])

        fingerprint = detect_wildcard(
            "example.com",
            probe_count=3,
            resolver_factory=factory,  # type: ignore[arg-type]
        )
        assert fingerprint.detected is True
        assert fingerprint.wildcard_ips == ["203.0.113.99"]
        assert len(fingerprint.probe_fqdns) == 3

        assert is_wildcard_match(["203.0.113.99"], [], [], fingerprint) is True
        assert is_wildcard_match(["203.0.113.99", "93.184.216.50"], [], [], fingerprint) is False
        assert is_wildcard_match(["93.184.216.34"], [], [], fingerprint) is False

        config = EnumConfig(domain="example.com", threads=4, wildcard_probes=3)
        report = enumerate_subdomains(
            config,
            labels=["api", "blog", "ghost", "hybrid", "missing"],
            resolver_factory=factory,  # type: ignore[arg-type]
        )

        assert report.target_domain == "example.com"
        assert report.wordlist_size == 5
        assert report.filtered_count == 1
        assert [f.fqdn for f in report.filtered_findings] == ["ghost.example.com"]
        assert report.filtered_findings[0].is_wildcard_filtered is True

        discovered = {f.fqdn: f for f in report.findings}
        assert list(discovered.keys()) == [
            "api.example.com",
            "blog.example.com",
            "hybrid.example.com",
        ]
        assert discovered["api.example.com"].a_records == ["93.184.216.34"]
        assert discovered["api.example.com"].aaaa_records == ["2606:2800:220:1:248:1893:25c8:1946"]
        assert discovered["blog.example.com"].cname_records == ["blog-host.cdn.example.net"]
        assert discovered["hybrid.example.com"].is_wildcard_filtered is False

    def test_threaded_enumeration_uses_per_thread_resolvers_and_handles_timeouts(self) -> None:
        created_threads: list[int] = []
        lock = threading.Lock()

        class _TimeoutAwareResolver:
            def __init__(self) -> None:
                with lock:
                    created_threads.append(threading.get_ident())

            def resolve(self, fqdn: str, rdtype: str) -> list[_FakeRdata]:
                if fqdn == "slow.example.com":
                    raise dns.exception.Timeout()
                if fqdn == "ok.example.com" and rdtype == "A":
                    return [_FakeRdata("93.184.216.34")]
                raise dns.resolver.NXDOMAIN()

        config = EnumConfig(domain="example.com", threads=4, wildcard_probes=0)
        progress_updates: list[tuple[int, int]] = []
        report = enumerate_subdomains(
            config,
            labels=["ok", "slow", "absent1", "absent2", "absent3", "absent4"],
            resolver_factory=_TimeoutAwareResolver,  # type: ignore[arg-type]
            progress_callback=lambda done, total: progress_updates.append((done, total)),
        )

        assert report.total_discovered == 1
        assert report.findings[0].fqdn == "ok.example.com"
        assert progress_updates[-1] == (6, 6)
        assert len(created_threads) >= 1

    def test_wildcard_cname_filtering(self) -> None:
        fp = WildcardFingerprint(
            detected=True,
            probe_fqdns=["subenum-wc-1.example.com"],
            wildcard_ips=[],
            wildcard_cnames=["parking.example.net"],
        )
        assert is_wildcard_match([], [], ["parking.example.net"], fp) is True
        assert is_wildcard_match([], [], ["real.example.net"], fp) is False
