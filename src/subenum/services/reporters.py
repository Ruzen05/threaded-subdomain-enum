"""Report exporters for JSON, CSV, Markdown, and XSS-escaped dark-mode HTML."""

from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path

from subenum.models import EnumReport


def render_json(report: EnumReport) -> str:
    """Render an EnumReport as formatted JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def export_json(report: EnumReport, output_path: Path | str) -> Path:
    """Write an EnumReport to a JSON file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_json(report), encoding="utf-8")
    return path


def render_csv(report: EnumReport) -> str:
    """Render an EnumReport as RFC 4180 CSV."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        [
            "fqdn",
            "a_records",
            "aaaa_records",
            "cname_records",
            "http_status",
            "http_url",
            "http_server",
            "http_title",
            "redirect_chain",
            "http_error",
            "is_wildcard_filtered",
        ]
    )
    for item in report.findings:
        writer.writerow(
            [
                item.fqdn,
                ";".join(item.a_records),
                ";".join(item.aaaa_records),
                ";".join(item.cname_records),
                "" if item.http_status is None else str(item.http_status),
                item.http_url or "",
                item.http_server or "",
                item.http_title or "",
                ";".join(item.redirect_chain),
                item.http_error or "",
                str(item.is_wildcard_filtered).lower(),
            ]
        )
    return buffer.getvalue()


def export_csv(report: EnumReport, output_path: Path | str) -> Path:
    """Write an EnumReport to a CSV file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_csv(report), encoding="utf-8")
    return path


def _escape_md_cell(value: str) -> str:
    """Escape pipe characters and newlines for Markdown table cells."""
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def render_markdown(report: EnumReport) -> str:
    """Render an EnumReport as a structured Markdown summary report."""
    lines = [
        f"# Subdomain Enumeration Report: `{report.target_domain}`",
        "",
        f"- **Started (UTC):** {report.started_at.isoformat()}",
        f"- **Completed (UTC):** {report.completed_at.isoformat()}",
        f"- **Duration:** {report.duration_seconds:.2f}s",
        f"- **Wordlist Entries:** {report.wordlist_size}",
        f"- **Threads:** {report.threads}",
        f"- **Resolvers:** {', '.join(report.resolvers) if report.resolvers else 'System Default'}",
        f"- **Wildcard Detected:** {'Yes' if report.wildcard_fingerprint.detected else 'No'}",
        f"- **Discovered Subdomains:** {report.total_discovered}",
        f"- **Wildcard Filtered:** {report.filtered_count}",
        f"- **HTTP Probing:** {'Enabled' if report.http_checked else 'Disabled'}",
        "",
    ]

    if report.wildcard_fingerprint.detected:
        wc_ips = ", ".join(report.wildcard_fingerprint.wildcard_ips) or "-"
        wc_cnames = ", ".join(report.wildcard_fingerprint.wildcard_cnames) or "-"
        lines.extend(
            [
                "## Wildcard Fingerprint",
                "",
                f"- **Wildcard IPs:** {wc_ips}",
                f"- **Wildcard CNAMEs:** {wc_cnames}",
                "",
            ]
        )

    lines.extend(
        [
            "## Discovered Subdomains",
            "",
            "| Subdomain | A Records | AAAA Records | CNAME | HTTP Status | Title | Server |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )

    if not report.findings:
        lines.append("| _No active subdomains discovered_ | - | - | - | - | - | - |")
    else:
        for item in report.findings:
            a_str = ", ".join(item.a_records) or "-"
            aaaa_str = ", ".join(item.aaaa_records) or "-"
            cname_str = ", ".join(item.cname_records) or "-"
            status_str = str(item.http_status) if item.http_status is not None else "-"
            title_str = _escape_md_cell(item.http_title or "-")
            server_str = _escape_md_cell(item.http_server or "-")
            lines.append(
                f"| `{_escape_md_cell(item.fqdn)}` | {_escape_md_cell(a_str)} | "
                f"{_escape_md_cell(aaaa_str)} | {_escape_md_cell(cname_str)} | "
                f"{status_str} | {title_str} | {server_str} |"
            )

    lines.append("")
    return "\n".join(lines)


def export_markdown(report: EnumReport, output_path: Path | str) -> Path:
    """Write an EnumReport to a Markdown file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(report), encoding="utf-8")
    return path


def _esc(value: str | None, fallback: str = "-") -> str:
    """HTML-escape text strictly for safe rendering in attributes and element bodies."""
    if value is None or value == "":
        return fallback
    return html.escape(value, quote=True)


def _status_badge(status: int | None) -> str:
    """Return an HTML status pill styled by HTTP status code class."""
    if status is None:
        return '<span class="badge badge-muted">-</span>'
    if 200 <= status < 300:
        cls = "badge-ok"
    elif 300 <= status < 400:
        cls = "badge-info"
    elif 400 <= status < 500:
        cls = "badge-warn"
    else:
        cls = "badge-err"
    return f'<span class="badge {cls}">{status}</span>'


def render_html(report: EnumReport) -> str:
    """Render an EnumReport as a dark-mode, XSS-escaped standalone HTML report."""
    target_escaped = _esc(report.target_domain)
    resolvers_text = _esc(", ".join(report.resolvers) if report.resolvers else "System Default")
    wc_status = "Detected" if report.wildcard_fingerprint.detected else "None"
    wc_ips = _esc(", ".join(report.wildcard_fingerprint.wildcard_ips), "-")
    wc_cnames = _esc(", ".join(report.wildcard_fingerprint.wildcard_cnames), "-")

    rows_html: list[str] = []
    for item in report.findings:
        a_text = _esc(", ".join(item.a_records), "-")
        aaaa_text = _esc(", ".join(item.aaaa_records), "-")
        cname_text = _esc(", ".join(item.cname_records), "-")
        title_text = _esc(item.http_title, "-")
        server_text = _esc(item.http_server, "-")
        url_text = _esc(item.http_url, "-")
        error_text = _esc(item.http_error, "")
        note_html = (
            f'<div class="subnote">{error_text}</div>'
            if error_text
            else (f'<div class="subnote">{url_text}</div>' if url_text != "-" else "")
        )
        rows_html.append(
            "<tr>"
            f"<td><code>{_esc(item.fqdn)}</code>{note_html}</td>"
            f"<td>{a_text}</td>"
            f"<td>{aaaa_text}</td>"
            f"<td>{cname_text}</td>"
            f"<td>{_status_badge(item.http_status)}</td>"
            f"<td>{title_text}</td>"
            f"<td>{server_text}</td>"
            "</tr>"
        )

    if not rows_html:
        rows_html.append(
            '<tr><td colspan="7" class="empty">No active subdomains discovered.</td></tr>'
        )

    wildcard_banner = ""
    if report.wildcard_fingerprint.detected:
        wildcard_banner = (
            '<section class="card wildcard-card">'
            "<h2>Wildcard DNS Fingerprint</h2>"
            f"<p><strong>Wildcard IPs:</strong> <code>{wc_ips}</code> &nbsp;|&nbsp; "
            f"<strong>Wildcard CNAMEs:</strong> <code>{wc_cnames}</code></p>"
            "</section>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Subenum Report - {target_escaped}</title>
  <style>
    :root {{
      --bg: #0b0f17;
      --surface: #131a26;
      --surface-alt: #192233;
      --border: #263248;
      --text: #e6edf7;
      --muted: #93a4be;
      --accent: #38bdf8;
      --ok: #22c55e;
      --info: #38bdf8;
      --warn: #f59e0b;
      --err: #ef4444;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 2rem;
      background: var(--bg);
      color: var(--text);
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      line-height: 1.5;
    }}
    .container {{ max-width: 1200px; margin: 0 auto; }}
    header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: baseline;
      gap: 1rem;
      margin-bottom: 1.5rem;
      border-bottom: 1px solid var(--border);
      padding-bottom: 1rem;
    }}
    h1 {{ margin: 0; font-size: 1.65rem; }}
    h1 span {{ color: var(--accent); }}
    .meta {{ color: var(--muted); font-size: 0.9rem; }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 1rem;
      margin-bottom: 1.5rem;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1rem 1.25rem;
    }}
    .card .label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; }}
    .card .value {{ font-size: 1.5rem; font-weight: 700; margin-top: 0.25rem; }}
    .wildcard-card {{ margin-bottom: 1.5rem; border-color: #3b4f73; }}
    .wildcard-card h2 {{ margin: 0 0 0.5rem 0; font-size: 1.05rem; color: var(--warn); }}
    .table-wrap {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow-x: auto;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.92rem; }}
    th, td {{ padding: 0.75rem 0.9rem; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ background: var(--surface-alt); color: var(--muted); font-weight: 600; font-size: 0.82rem; text-transform: uppercase; }}
    tr:last-child td {{ border-bottom: none; }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.88em;
      color: var(--accent);
    }}
    .subnote {{ color: var(--muted); font-size: 0.78rem; margin-top: 0.2rem; word-break: break-all; }}
    .badge {{
      display: inline-block;
      padding: 0.15rem 0.5rem;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
    }}
    .badge-ok {{ background: rgba(34, 197, 94, 0.15); color: var(--ok); }}
    .badge-info {{ background: rgba(56, 189, 248, 0.15); color: var(--info); }}
    .badge-warn {{ background: rgba(245, 158, 11, 0.15); color: var(--warn); }}
    .badge-err {{ background: rgba(239, 68, 68, 0.15); color: var(--err); }}
    .badge-muted {{ background: rgba(147, 164, 190, 0.12); color: var(--muted); }}
    .empty {{ text-align: center; color: var(--muted); padding: 2rem; }}
    footer {{ margin-top: 1.5rem; color: var(--muted); font-size: 0.82rem; text-align: right; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>Subdomain Report: <span>{target_escaped}</span></h1>
      <div class="meta">Completed {_esc(report.completed_at.isoformat())} &bull; Resolvers: {resolvers_text}</div>
    </header>
    <section class="grid">
      <div class="card"><div class="label">Discovered</div><div class="value">{report.total_discovered}</div></div>
      <div class="card"><div class="label">Wildcard Filtered</div><div class="value">{report.filtered_count}</div></div>
      <div class="card"><div class="label">HTTP Reachable</div><div class="value">{report.http_reachable_count}</div></div>
      <div class="card"><div class="label">Wildcard DNS</div><div class="value">{wc_status}</div></div>
      <div class="card"><div class="label">Duration</div><div class="value">{report.duration_seconds:.2f}s</div></div>
    </section>
    {wildcard_banner}
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Subdomain</th>
            <th>A Records</th>
            <th>AAAA Records</th>
            <th>CNAME</th>
            <th>HTTP</th>
            <th>Title</th>
            <th>Server</th>
          </tr>
        </thead>
        <tbody>
          {"".join(rows_html)}
        </tbody>
      </table>
    </div>
    <footer>Generated by subenum &bull; Threaded DNS Subdomain Enumerator</footer>
  </div>
</body>
</html>
"""


def export_html(report: EnumReport, output_path: Path | str) -> Path:
    """Write an EnumReport to a standalone dark-mode HTML file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(report), encoding="utf-8")
    return path
