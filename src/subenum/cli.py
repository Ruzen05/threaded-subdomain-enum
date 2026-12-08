"""Typer + Rich command-line interface for subenum."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn
from rich.table import Table

from subenum import __version__
from subenum.config import EnumConfig
from subenum.models import EnumReport
from subenum.services.dns_engine import (
    enumerate_subdomains,
    get_builtin_wordlist_path,
    load_wordlist,
    validate_domain,
)
from subenum.services.http_probe import probe_findings
from subenum.services.reporters import export_csv, export_html, export_json, export_markdown

app = typer.Typer(
    name="subenum",
    help="Threaded DNS subdomain enumerator with wildcard filtering and SSRF-safe HTTP probing.",
    no_args_is_help=True,
    add_completion=False,
)

console = Console()
err_console = Console(stderr=True)


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            help="Show subenum version and exit.",
            is_eager=True,
        ),
    ] = False,
) -> None:
    """Threaded DNS subdomain enumeration CLI."""
    if version:
        console.print(f"subenum {__version__}")
        raise typer.Exit()


def _render_findings_table(report: EnumReport) -> Table:
    """Build a Rich summary table of discovered subdomains."""
    table = Table(
        title=f"Discovered Subdomains for {report.target_domain}",
        show_lines=False,
        header_style="bold cyan",
    )
    table.add_column("Subdomain", style="bold white", no_wrap=True)
    table.add_column("A Records", style="green")
    table.add_column("AAAA Records", style="blue")
    table.add_column("CNAME", style="magenta")
    if report.http_checked:
        table.add_column("HTTP", justify="right")
        table.add_column("Title", style="yellow")
        table.add_column("Server", style="dim")

    for finding in report.findings:
        row: list[str] = [
            finding.fqdn,
            ", ".join(finding.a_records) or "-",
            ", ".join(finding.aaaa_records) or "-",
            ", ".join(finding.cname_records) or "-",
        ]
        if report.http_checked:
            if finding.http_status is not None:
                status_text = str(finding.http_status)
            elif finding.http_error:
                status_text = "ERR"
            else:
                status_text = "-"
            row.extend(
                [
                    status_text,
                    finding.http_title or "-",
                    finding.http_server or "-",
                ]
            )
        table.add_row(*row)

    return table


@app.command()
def scan(
    domain: Annotated[
        str,
        typer.Argument(help="Target root domain to enumerate (e.g. example.com)."),
    ],
    wordlist: Annotated[
        Path | None,
        typer.Option(
            "--wordlist",
            "-w",
            help="Path to a custom subdomain wordlist file. Defaults to the built-in top-200 list.",
        ),
    ] = None,
    threads: Annotated[
        int,
        typer.Option(
            "--threads",
            "-t",
            min=1,
            max=512,
            help="Number of concurrent DNS/HTTP worker threads.",
        ),
    ] = 32,
    http_check: Annotated[
        bool,
        typer.Option(
            "--http-check",
            help="Probe discovered subdomains over HTTPS/HTTP with SSRF protection.",
        ),
    ] = False,
    resolvers: Annotated[
        str | None,
        typer.Option(
            "--resolvers",
            "-r",
            help="Comma-separated custom DNS resolver IPs (e.g. 1.1.1.1,8.8.8.8).",
        ),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout",
            min=0.1,
            help="Per-query DNS timeout in seconds.",
        ),
    ] = 3.0,
    http_timeout: Annotated[
        float,
        typer.Option(
            "--http-timeout",
            min=0.1,
            help="HTTP probe request timeout in seconds.",
        ),
    ] = 5.0,
    wildcard_probes: Annotated[
        int,
        typer.Option(
            "--wildcard-probes",
            min=0,
            max=10,
            help="Number of randomized nonexistent subdomains queried to detect wildcards.",
        ),
    ] = 3,
    allow_private: Annotated[
        bool,
        typer.Option(
            "--allow-private",
            help="Allow HTTP probing against private/loopback IP ranges (disabled by default).",
        ),
    ] = False,
    out_json: Annotated[
        Path | None,
        typer.Option("--out-json", help="Export report to JSON file."),
    ] = None,
    out_csv: Annotated[
        Path | None,
        typer.Option("--out-csv", help="Export report to CSV file."),
    ] = None,
    out_md: Annotated[
        Path | None,
        typer.Option("--out-md", help="Export report to Markdown file."),
    ] = None,
    out_html: Annotated[
        Path | None,
        typer.Option("--out-html", help="Export report to HTML file."),
    ] = None,
) -> None:
    """Enumerate subdomains for a target domain using threaded DNS queries."""
    try:
        normalized_domain = validate_domain(domain)
        config = EnumConfig.from_env(
            normalized_domain,
            wordlist_path=wordlist,
            threads=threads,
            dns_timeout=timeout,
            resolvers=resolvers,
            http_check=http_check,
            http_timeout=http_timeout,
            wildcard_probes=wildcard_probes,
            allow_private_targets=allow_private,
        )
        labels = load_wordlist(config.wordlist_path)
    except (ValueError, FileNotFoundError) as exc:
        err_console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    resolver_display = ", ".join(config.resolvers) if config.resolvers else "System Default"
    console.print(
        Panel.fit(
            f"[bold cyan]Target:[/bold cyan] {config.domain}  "
            f"[bold cyan]Words:[/bold cyan] {len(labels)}  "
            f"[bold cyan]Threads:[/bold cyan] {config.threads}  "
            f"[bold cyan]Resolvers:[/bold cyan] {resolver_display}",
            title="subenum",
            border_style="cyan",
        )
    )

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
        transient=True,
    ) as progress:
        dns_task = progress.add_task("Enumerating DNS...", total=max(len(labels), 1))

        def _on_dns_progress(completed: int, total: int) -> None:
            progress.update(dns_task, completed=completed, total=total)

        report = enumerate_subdomains(
            config,
            labels=labels,
            progress_callback=_on_dns_progress,
        )

        if config.http_check and report.findings:
            http_task = progress.add_task("Probing HTTP/HTTPS...", total=len(report.findings))

            def _on_http_progress(completed: int, total: int) -> None:
                progress.update(http_task, completed=completed, total=total)

            probe_findings(report, config, progress_callback=_on_http_progress)
        elif config.http_check:
            report.http_checked = True

    if report.wildcard_fingerprint.detected:
        wc_ips = ", ".join(report.wildcard_fingerprint.wildcard_ips) or "-"
        console.print(
            f"[yellow]Wildcard DNS detected[/yellow] (IPs: {wc_ips}) — "
            f"filtered {report.filtered_count} false-positive matches."
        )

    if report.findings:
        console.print(_render_findings_table(report))
    else:
        console.print("[dim]No active non-wildcard subdomains discovered.[/dim]")

    console.print(
        f"[bold green]Done:[/bold green] {report.total_discovered} discovered, "
        f"{report.filtered_count} wildcard-filtered in {report.duration_seconds:.2f}s."
    )

    exported: list[str] = []
    if out_json is not None:
        exported.append(f"JSON: {export_json(report, out_json)}")
    if out_csv is not None:
        exported.append(f"CSV: {export_csv(report, out_csv)}")
    if out_md is not None:
        exported.append(f"Markdown: {export_markdown(report, out_md)}")
    if out_html is not None:
        exported.append(f"HTML: {export_html(report, out_html)}")

    if exported:
        console.print("[cyan]Exported:[/cyan] " + " | ".join(exported))


@app.command()
def wordlists(
    preview: Annotated[
        int,
        typer.Option(
            "--preview",
            "-n",
            min=1,
            max=50,
            help="Number of sample labels to preview from the built-in wordlist.",
        ),
    ] = 15,
) -> None:
    """Display built-in curated wordlist details and sample entries."""
    labels = load_wordlist(None)
    sample_path = get_builtin_wordlist_path()
    location = str(sample_path) if sample_path is not None else "packaged (subenum.data)"

    table = Table(title="Built-in Subdomain Wordlists", header_style="bold cyan")
    table.add_column("Name", style="bold white")
    table.add_column("Entries", justify="right", style="green")
    table.add_column("Source", style="dim")
    table.add_row("subdomains_top200", str(len(labels)), location)
    console.print(table)

    sample_entries = ", ".join(labels[:preview])
    console.print(f"[cyan]Preview ({min(preview, len(labels))}):[/cyan] {sample_entries}")
