"""Unit tests for SSRF-safe HTTP probing, multi-format reporters, and Typer CLI."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from subenum.cli import app
from subenum.config import EnumConfig
from subenum.models import EnumReport, SubdomainFinding, WildcardFingerprint
from subenum.services.http_probe import (
    extract_html_title,
    is_ip_allowed,
    probe_findings,
    probe_subdomain,
)
from subenum.services.reporters import (
    export_csv,
    export_html,
    export_json,
    export_markdown,
    render_csv,
    render_html,
    render_json,
    render_markdown,
)


class TestSSRFAndHTTPProbe:
    @pytest.mark.parametrize(
        ("ip_str", "expected"),
        [
            ("93.184.216.34", True),
            ("1.1.1.1", True),
            ("2606:2800:220:1:248:1893:25c8:1946", True),
            ("127.0.0.1", False),
            ("10.0.0.5", False),
            ("172.16.12.1", False),
            ("192.168.1.10", False),
            ("169.254.169.254", False),
            ("100.64.0.1", False),
            ("0.0.0.0", False),
            ("::1", False),
            ("fe80::1", False),
            ("::ffff:127.0.0.1", False),
            ("not-an-ip", False),
        ],
    )
    def test_is_ip_allowed(self, ip_str: str, expected: bool) -> None:
        assert is_ip_allowed(ip_str, allow_private_targets=False) is expected

    def test_private_ip_blocked_by_default_and_allowed_with_override(self) -> None:
        called = False

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal called
            called = True
            return httpx.Response(200, text="<html><title>Internal</title></html>")

        transport = httpx.MockTransport(handler)
        finding = SubdomainFinding(fqdn="internal.example.com", a_records=["127.0.0.1"])

        blocked_cfg = EnumConfig(domain="example.com", allow_private_targets=False)
        probe_subdomain(finding, blocked_cfg, transport=transport)
        assert called is False
        assert finding.http_status is None
        assert finding.http_error is not None
        assert "disallowed IP" in finding.http_error

        allowed_finding = SubdomainFinding(fqdn="internal.example.com", a_records=["127.0.0.1"])
        allowed_cfg = EnumConfig(domain="example.com", allow_private_targets=True)
        probe_subdomain(allowed_finding, allowed_cfg, transport=transport)
        assert called is True
        assert allowed_finding.http_status == 200
        assert allowed_finding.http_title == "Internal"

    def test_redirect_to_metadata_ip_is_blocked(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "redir.example.com":
                return httpx.Response(
                    302,
                    headers={"Location": "http://169.254.169.254/latest/meta-data/"},
                )
            pytest.fail(f"Unsafe redirect target should not have been requested: {request.url}")

        transport = httpx.MockTransport(handler)
        finding = SubdomainFinding(fqdn="redir.example.com", a_records=["93.184.216.34"])
        cfg = EnumConfig(domain="example.com", allow_private_targets=False)

        probe_subdomain(finding, cfg, transport=transport)
        assert finding.http_status is None
        assert finding.http_error is not None
        assert "169.254.169.254" in finding.http_error

    def test_http_fallback_redirects_and_title_extraction(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.scheme == "https":
                raise httpx.ConnectError("TLS handshake failed", request=request)
            if request.url.path in {"", "/"}:
                return httpx.Response(
                    301,
                    headers={"Location": "http://app.example.com/login"},
                )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html; charset=utf-8", "Server": "nginx/1.27"},
                text="<html><head><TITLE>  Portal &amp; Login  </TITLE></head><body>ok</body></html>",
            )

        transport = httpx.MockTransport(handler)
        report = EnumReport(
            target_domain="example.com",
            started_at=datetime.now(UTC),
            completed_at=datetime.now(UTC),
            duration_seconds=0.1,
            wordlist_size=1,
            threads=2,
            findings=[SubdomainFinding(fqdn="app.example.com", a_records=["93.184.216.34"])],
        )
        cfg = EnumConfig(domain="example.com", http_check=True, threads=2)
        probe_findings(report, cfg, transport=transport)

        assert report.http_checked is True
        finding = report.findings[0]
        assert finding.http_status == 200
        assert finding.http_url == "http://app.example.com/login"
        assert finding.http_server == "nginx/1.27"
        assert finding.http_title == "Portal & Login"
        assert finding.redirect_chain == ["http://app.example.com/login"]
        assert finding.http_error is None

    def test_extract_html_title_edge_cases(self) -> None:
        assert extract_html_title("") is None
        assert extract_html_title("<html><body>no title</body></html>") is None
        assert extract_html_title("<title>  Hello\n   World </title>") == "Hello World"


class TestReportersAndXSS:
    def _sample_report(self) -> EnumReport:
        now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
        return EnumReport(
            target_domain="example.com",
            started_at=now,
            completed_at=now,
            duration_seconds=1.25,
            wordlist_size=10,
            threads=8,
            resolvers=["1.1.1.1"],
            wildcard_fingerprint=WildcardFingerprint(
                detected=True,
                probe_fqdns=["subenum-wc-1.example.com"],
                wildcard_ips=["203.0.113.55"],
            ),
            findings=[
                SubdomainFinding(
                    fqdn="xss.example.com",
                    a_records=["93.184.216.34"],
                    aaaa_records=["2606:2800:220:1:248:1893:25c8:1946"],
                    cname_records=[],
                    http_status=200,
                    http_url="https://xss.example.com",
                    http_server='<img src=x onerror="alert(1)">',
                    http_title="<script>alert('xss')</script>",
                )
            ],
            filtered_count=2,
            http_checked=True,
        )

    def test_json_csv_markdown_exports(self, tmp_path: Path) -> None:
        report = self._sample_report()

        json_path = export_json(report, tmp_path / "nested" / "report.json")
        parsed = json.loads(json_path.read_text(encoding="utf-8"))
        assert parsed["target_domain"] == "example.com"
        assert parsed["summary"]["discovered"] == 1
        assert parsed["summary"]["wildcard_filtered"] == 2
        assert parsed["findings"][0]["fqdn"] == "xss.example.com"
        assert render_json(report).strip().startswith("{")

        csv_path = export_csv(report, tmp_path / "report.csv")
        rows = list(csv.DictReader(io.StringIO(csv_path.read_text(encoding="utf-8"))))
        assert len(rows) == 1
        assert rows[0]["fqdn"] == "xss.example.com"
        assert rows[0]["a_records"] == "93.184.216.34"
        assert rows[0]["http_status"] == "200"
        assert "fqdn,a_records" in render_csv(report)

        md_path = export_markdown(report, tmp_path / "report.md")
        md_text = md_path.read_text(encoding="utf-8")
        assert "# Subdomain Enumeration Report: `example.com`" in md_text
        assert "`xss.example.com`" in md_text
        assert render_markdown(report) == md_text

    def test_html_export_escapes_xss_payloads(self, tmp_path: Path) -> None:
        report = self._sample_report()
        html_path = export_html(report, tmp_path / "report.html")
        html_text = html_path.read_text(encoding="utf-8")

        assert "<script>alert('xss')</script>" not in html_text
        assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_text
        assert '<img src=x onerror="alert(1)">' not in html_text
        assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in html_text
        assert render_html(report) == html_text


class TestTyperCLI:
    def test_cli_help_and_wordlists(self) -> None:
        runner = CliRunner()
        help_res = runner.invoke(app, ["--help"])
        assert help_res.exit_code == 0
        assert "scan" in help_res.stdout
        assert "wordlists" in help_res.stdout

        wl_res = runner.invoke(app, ["wordlists", "--preview", "5"])
        assert wl_res.exit_code == 0
        assert "subdomains_top200" in wl_res.stdout

    def test_cli_scan_invalid_domain_exits_nonzero(self) -> None:
        runner = CliRunner()
        res = runner.invoke(app, ["scan", "https://bad-domain"])
        assert res.exit_code == 1

    def test_cli_scan_exports_reports(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)

        def fake_enumerate(config: EnumConfig, **kwargs: object) -> EnumReport:
            return EnumReport(
                target_domain=config.domain,
                started_at=now,
                completed_at=now,
                duration_seconds=0.05,
                wordlist_size=2,
                threads=config.threads,
                resolvers=list(config.resolvers),
                findings=[
                    SubdomainFinding(fqdn=f"api.{config.domain}", a_records=["93.184.216.34"])
                ],
                filtered_count=0,
            )

        def fake_probe(report: EnumReport, config: EnumConfig, **kwargs: object) -> EnumReport:
            report.http_checked = True
            report.findings[0].http_status = 200
            report.findings[0].http_title = "API Gateway"
            return report

        monkeypatch.setattr("subenum.cli.enumerate_subdomains", fake_enumerate)
        monkeypatch.setattr("subenum.cli.probe_findings", fake_probe)

        out_json = tmp_path / "out.json"
        out_csv = tmp_path / "out.csv"
        out_html = tmp_path / "out.html"

        runner = CliRunner()
        res = runner.invoke(
            app,
            [
                "scan",
                "example.com",
                "--threads",
                "4",
                "--resolvers",
                "1.1.1.1,8.8.8.8",
                "--http-check",
                "--out-json",
                str(out_json),
                "--out-csv",
                str(out_csv),
                "--out-html",
                str(out_html),
            ],
        )

        assert res.exit_code == 0, res.stdout
        assert "api.example.com" in res.stdout
        assert out_json.is_file()
        assert out_csv.is_file()
        assert out_html.is_file()
        assert json.loads(out_json.read_text(encoding="utf-8"))["findings"][0]["http_status"] == 200
