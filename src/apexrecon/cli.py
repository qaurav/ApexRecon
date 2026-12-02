from __future__ import annotations

import asyncio
import textwrap
from dataclasses import replace
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich import box
from rich.console import Console
from rich.markdown import Markdown
from rich.markup import escape
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import __version__
from .ai import PROVIDERS, LLMError, summarize
from .config import Settings
from .models import source_failed
from .db import Scan, Target, open_db, save_scan
from .delta import compute_delta, latest_two
from .export import (ip_label, render_burp, render_csv, render_html, render_json, render_pdf, render_targets,
                     scan_to_dict, sort_hosts, top_findings)
from .modules import REGISTRY
from .modules.dorks import dorks_for, search_link
from .orchestrator import run_scan
from .risk import host_risk
from .util import load_scope, normalize_domain, target_in_scope

app = typer.Typer(help="ApexRecon: passive-first OSINT reconnaissance and attack-surface monitoring. Authorized use only.",
                  no_args_is_help=True)
console = Console()
RISK_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "cyan", "info": "dim"}
DbOpt = Annotated[str, typer.Option("--db", help="SQLite database path")]


def _open(db: str):
    try:
        return open_db(db)
    except RuntimeError as e:
        console.print(f"[bold red]{escape(str(e))}[/]")
        raise typer.Exit(code=1)


def _risk(r: str) -> str:
    return f"[{RISK_STYLE.get(r, 'dim')}]{r}[/]"


@app.callback()
def _root() -> None:
    pass


@app.command()
def version() -> None:
    """Print the version."""
    console.print(f"apexrecon {__version__}")


@app.command()
def scan(
    target: Annotated[str, typer.Option("--target", "-t", help="Domain to assess, e.g. example.com")],
    module: Annotated[Optional[list[str]], typer.Option("--module", "-m", help=f"Modules to run (default: all). Available: {', '.join(REGISTRY)}")] = None,
    all_modules: Annotated[bool, typer.Option("--all", help="Run every module (default when no --module given)")] = False,
    scope_file: Annotated[Optional[Path], typer.Option("--scope-file", help="Approved scope, one domain per line. Target must be inside it.")] = None,
    db: DbOpt = "apexrecon.db",
    resolve: Annotated[bool, typer.Option("--resolve/--no-resolve", help="Resolve DNS and filter wildcard false positives")] = True,
    probe: Annotated[bool, typer.Option("--probe", help="ACTIVE: HTTP HEAD requests to the target's resolved hosts")] = False,
    check_buckets: Annotated[bool, typer.Option("--check-buckets", help="Check candidate cloud bucket names with the cloud providers")] = False,
    fetch_docs: Annotated[bool, typer.Option("--fetch-docs", help="Download archived documents (from the Wayback Machine) to read metadata")] = False,
    dns_server: Annotated[Optional[list[str]], typer.Option("--dns-server", help="Resolver to use, e.g. 1.1.1.1 (repeatable)")] = None,
    ai_summarize: Annotated[bool, typer.Option("--ai-summarize", help="Generate an AI executive summary after the scan")] = False,
    ai_provider: Annotated[str, typer.Option("--ai-provider", help="ollama (local, default) or gemini (external, redacted)")] = "ollama",
    show_all: Annotated[bool, typer.Option("--show-all", help="Also list wildcard false positives")] = False,
    max_rows: Annotated[int, typer.Option(help="Rows of the host table to print")] = 40,
) -> None:
    """Run reconnaissance against TARGET using public data sources."""
    try:
        domain = normalize_domain(target)
    except ValueError as e:
        raise typer.BadParameter(str(e), param_hint="--target")
    if scope_file is not None:
        if not scope_file.exists():
            raise typer.BadParameter(f"{scope_file} not found", param_hint="--scope-file")
        if not target_in_scope(domain, load_scope(scope_file)):
            console.print(f"[bold red]Refusing to scan:[/] {domain} is not listed in {scope_file}.")
            raise typer.Exit(code=2)
    else:
        console.print("[yellow]No --scope-file given. Only assess domains you are authorized to test.[/]")
    if probe and not resolve:
        raise typer.BadParameter("--probe needs DNS resolution (remove --no-resolve)", param_hint="--probe")
    if ai_provider not in PROVIDERS:
        raise typer.BadParameter(f"choose from {', '.join(PROVIDERS)}", param_hint="--ai-provider")

    modules = list(REGISTRY) if (all_modules or not module) else module
    settings = replace(Settings.from_env(), dns_nameservers=tuple(dns_server or ()), check_buckets=check_buckets, fetch_docs=fetch_docs)
    stages = (2 if resolve else 0) + 1                      # triage, dns-audit (if resolving) and IP enrichment
    columns = (SpinnerColumn(), TextColumn("[bold]{task.description}"), BarColumn(), TaskProgressColumn(), TimeElapsedColumn())
    with Progress(*columns, console=console, transient=True) as progress:
        task = progress.add_task(f"Scanning {domain}", total=len(modules) + stages)

        def on_event(kind: str, name: str) -> None:
            progress.update(task, advance=1, description=f"Scanning {domain}: finished {name}")

        try:
            result = asyncio.run(run_scan(domain, modules, settings, resolve=resolve, probe=probe, on_event=on_event))
        except ValueError as e:
            raise typer.BadParameter(str(e), param_hint="--module")

    engine = _open(db)
    with Session(engine) as session:
        scan_id = save_scan(session, result)
        data = scan_to_dict(session, scan_id)

        health = Table(title="Source health")
        health.add_column("Source")
        health.add_column("Status", overflow="fold")
        for name, status in result.source_status.items():
            style = "green" if status.startswith("ok") else "yellow" if status.startswith(("skipped", "unchecked", "partial")) else "red"
            health.add_row(name, f"[{style}]{escape(status)}[/]")
        console.print(health)
        failed = [n for n, st in result.source_status.items() if source_failed(st)]
        if failed:
            console.print(f"[yellow]{len(failed)} source(s) failed or only partly worked ({', '.join(failed)}). Results may be "
                          "incomplete; re-run before treating missing assets or changes as real.[/]")

        cdn_by_ip = {i.ip: i.cdn for i in result.ips}
        rows = sort_hosts([{"name": s.name, "ips": sorted(s.resolved_ips or s.ips), "dns_status": s.dns_status, "http": s.http_status,
                            "server": s.server, "sources": sorted(s.sources), "tags": s.tags, "cname": s.cname,
                            "risk": host_risk(s.tags, s.dns_status)} for s in result.subdomains if show_all or s.dns_status != "wildcard"])
        # Compact table: the hostname never wraps, short columns keep a minimum width so words are never split,
        # and the HTTP column only appears when a probe actually produced data.
        show_http = any(s["http"] is not None for s in rows)
        table = Table(title=f"Hosts of {domain} (resolving hosts first, then by risk)", box=box.SIMPLE_HEAD)
        table.add_column("Host", no_wrap=True)
        table.add_column("IPs", min_width=15)
        table.add_column("DNS", min_width=10)
        if show_http:
            table.add_column("HTTP", min_width=4)
        table.add_column("Sources", min_width=11)
        table.add_column("Hints", min_width=11)
        for s in rows[:max_rows]:
            cells = [s["name"], ip_label(s["ips"], cdn_by_ip) if s["ips"] else (f"CNAME {s['cname']}" if s["cname"] else "-"),
                     "[yellow]unknown[/]" if s["dns_status"] == "unknown" else (s["dns_status"] or "-")]
            if show_http:
                cells.append("-" if s["http"] is None else f"{s['http']} {s['server'] or ''}".strip())
            cells += [", ".join(s["sources"]), f"[{RISK_STYLE.get(s['risk'], 'dim')}]{', '.join(s['tags'])}[/]" if s["tags"] else ""]
            table.add_row(*cells)
        console.print(table)
        if len(rows) > max_rows:
            console.print(f"... {len(rows) - max_rows} more hosts (see `apexrecon export`)")

        if result.ips:
            ip_table = Table(title="IP context")
            for col in ("IP", "Network / ASN", "Country", "Exposure (cached)"):
                ip_table.add_column(col, overflow="fold")
            for i in result.ips[:25]:
                owner = (i.network or "-") + (f"\nAS{i.asn} {i.as_name or ''}".rstrip() if i.asn else "")
                exposure = (f"[dim]CDN edge ({i.cdn}), origin hidden[/]" if i.cdn
                            else (", ".join(i.services) if i.services else ",".join(map(str, i.ports))) or "-")
                ip_table.add_row(i.ip + (" [dim](historical)[/]" if i.historical else ""), owner, i.country or "-", exposure)
            console.print(ip_table)

        top = top_findings(data, 15)
        if top:
            t = Table(title="Top findings")
            for col in ("Risk", "Category", "Asset", "Detail"):
                t.add_column(col, overflow="fold", no_wrap=(col == "Asset"))
            for f in top:
                t.add_row(_risk(f["risk"]), f["category"], f["asset"], textwrap.shorten(f["detail"], width=110, placeholder="..."))
            console.print(t)

        for err in result.errors:
            console.print(f"[yellow]warning:[/] {err}")

        if data["delta"]:
            kinds = data["delta"]["kinds"].values()
            added = sum(len(k["added"]) for k in kinds)
            removed = sum(len(k["removed"]) for k in kinds)
            unverified = sum(len(k["unverified_added"]) + len(k["unverified_removed"]) for k in kinds)
            console.print(f"[bold]Since scan #{data['delta']['old_scan']}:[/] [bold red]+{added} confirmed new[/], {removed} confirmed gone, "
                          f"{len(data['delta']['changed'])} changed"
                          + (f", [yellow]{unverified} unverified (a source failed in one of the scans)[/]" if unverified else "")
                          + f". Details: apexrecon delta -t {domain}")

        if ai_summarize:
            try:
                with console.status(f"Generating summary with {ai_provider}..."):
                    text = asyncio.run(summarize(data, settings, ai_provider))
                row = session.get(Scan, scan_id)
                if row is not None:
                    row.ai_summary = text
                    session.commit()
                console.print(Panel(Markdown(text), title="AI summary"))
            except (LLMError, ValueError) as e:
                console.print(f"[yellow]AI summary skipped:[/] {escape(str(e))}")

    def count(st: str) -> int:
        return sum(1 for s in result.subdomains if s.dns_status == st)

    lines = [f"{len(result.subdomains)} hostnames found"]
    if resolve:
        lines.append(f"{count('resolved')} resolved, {count('unresolved')} not resolving, {count('wildcard')} wildcard false positives discarded"
                     + (f", [yellow]{count('unknown')} unknown (DNS lookup failed)[/]" if count("unknown") else "")
                     + (f" (wildcard IPs: {', '.join(result.wildcard_ips)})" if result.wildcard_enabled else ""))
    unchecked = sum(1 for b in result.buckets if b.access_status == "unchecked")
    found_buckets = len(result.buckets) - unchecked
    bucket_text = f"{found_buckets} cloud buckets found" + (f" ({unchecked} candidate names NOT checked: use --check-buckets)" if unchecked else "")
    lines.append(f"{len(result.routes)} notable routes, {bucket_text}")
    lines.append(f"{len(result.documents)} documents, {len(result.identity)} identity indicators, {len(result.dork_hits)} search hits")
    if result.dns:
        issues = sum(1 for r in result.dns if r.risk in ("medium", "high", "critical"))
        unknown_checks = sum(1 for r in result.dns if r.value == "(lookup failed)")
        lines.append(f"{len(result.dns)} DNS records audited, {issues} issues (SPF/DMARC/CAA/dangling CNAME)"
                     + (f", [yellow]{unknown_checks} checks unknown (lookup failed)[/]" if unknown_checks else ""))
    historical = [i for i in result.ips if i.historical]
    if historical:
        origin = sum(1 for i in historical if i.risk in ("medium", "high"))
        lines.append(f"{len(historical)} historical addresses from passive DNS"
                     + (f", [yellow]{origin} possible origin server(s) behind the CDN (see Top findings)[/]" if origin else ""))
    lines.append(f"{len(result.ips)} IPs | saved as scan #{scan_id} in {db} | export: apexrecon export --scan-id {scan_id} --format html")
    console.print(Panel("\n".join(lines), title="Done"))


@app.command()
def history(target: Annotated[Optional[str], typer.Option("--target", "-t")] = None, db: DbOpt = "apexrecon.db") -> None:
    """List stored scans."""
    with Session(_open(db)) as session:
        q = select(Scan, Target).join(Target).order_by(Scan.id)
        if target:
            q = q.where(Target.domain_name == normalize_domain(target))
        t = Table(title="Scans")
        for col in ("ID", "Target", "Started (UTC)", "Modules", "Options", "AI summary"):
            t.add_column(col)
        for scan_row, tgt in session.execute(q):
            t.add_row(str(scan_row.id), tgt.domain_name, scan_row.started_at.strftime("%Y-%m-%d %H:%M"), scan_row.modules,
                      scan_row.options or "-", "yes" if scan_row.ai_summary else "-")
        console.print(t)


@app.command()
def delta(
    target: Annotated[str, typer.Option("--target", "-t")],
    from_scan: Annotated[Optional[int], typer.Option("--from", help="Older scan id (default: second most recent)")] = None,
    to_scan: Annotated[Optional[int], typer.Option("--to", help="Newer scan id (default: most recent)")] = None,
    full: Annotated[bool, typer.Option("--full", help="List every changed asset (default: first 20 per category)")] = False,
    db: DbOpt = "apexrecon.db",
) -> None:
    """Compare two scans. New assets are red. Changes caused by a failed source are shown as unverified."""
    domain = normalize_domain(target)
    with Session(_open(db)) as session:
        if from_scan is None or to_scan is None:
            pair = latest_two(session, domain)
            if not pair:
                console.print(f"[yellow]Need at least two scans of {domain}. Run another scan first.[/]")
                raise typer.Exit(code=1)
            from_scan, to_scan = pair
        try:
            rep = compute_delta(session, from_scan, to_scan)
        except ValueError as e:
            raise typer.BadParameter(str(e))
    console.print(Panel(f"{rep.target}: scan #{rep.old_scan} -> #{rep.new_scan}\n[bold red]+{rep.total_added} confirmed new[/], "
                        f"{rep.total_removed} confirmed gone, {len(rep.changed)} changed attributes, "
                        f"[yellow]{rep.total_unverified} unverified[/]", title="Delta summary"))
    for w in rep.warnings:
        console.print(f"[yellow]warning:[/] {escape(w)}")
    if rep.modules_differ:
        console.print("[yellow]The scans used different modules; some differences may reflect coverage, not change.[/]")
    limit = None if full else 20

    def show(items: list[str], style: str, prefix: str) -> None:
        for a in items[:limit]:
            console.print(f"  [{style}]{prefix} {escape(a)}[/]")
        if limit is not None and len(items) > limit:
            console.print(f"  [dim]... {len(items) - limit} more (use --full)[/]")

    for kind, k in rep.kinds.items():
        if k.added or k.removed:
            console.print(f"[bold]{kind}[/] ({k.unchanged} unchanged)")
            show(k.added, "bold red", "+")
            show(k.removed, "dim", "-")
        if k.unverified_added or k.unverified_removed:
            console.print(f"[bold yellow]{kind} (unverified)[/]")
            show(k.unverified_added, "yellow", "? new?")
            show(k.unverified_removed, "yellow", "? gone?")
    if rep.changed:
        t = Table(title="Changed attributes")
        for col in ("Asset", "Field", "Before", "After"):
            t.add_column(col, overflow="fold")
        for c in rep.changed[:limit]:
            t.add_row(c.asset, c.field, c.old, c.new)
        console.print(t)


@app.command("summarize")
def summarize_cmd(
    scan_id: Annotated[int, typer.Option("--scan-id")],
    provider: Annotated[str, typer.Option(help="ollama (local, default) or gemini (external, redacted)")] = "ollama",
    redact: Annotated[Optional[bool], typer.Option("--redact/--no-redact", help="Replace domain/IPs/emails before sending (default: on for gemini, off for ollama)")] = None,
    db: DbOpt = "apexrecon.db",
) -> None:
    """Generate (and store) an AI executive summary for a scan."""
    engine = _open(db)
    with Session(engine) as session:
        try:
            data = scan_to_dict(session, scan_id)
            text = asyncio.run(summarize(data, Settings.from_env(), provider, redact))
        except (ValueError, LLMError) as e:
            console.print(f"[bold red]{escape(str(e))}[/]")
            raise typer.Exit(code=1)
        row = session.get(Scan, scan_id)
        if row is not None:
            row.ai_summary = text
            session.commit()
    console.print(Markdown(text))



@app.command()
def export(
    scan_id: Annotated[int, typer.Option("--scan-id")],
    fmt: Annotated[str, typer.Option("--format", "-f", help="html | pdf | json | csv | targets (hosts.txt + ips.txt for Nmap) | burp (scope JSON)")] = "html",
    out: Annotated[Optional[Path], typer.Option("--out", "-o", help="Output file (for `targets`: the base name)")] = None,
    db: DbOpt = "apexrecon.db",
) -> None:
    """Export a stored scan as a report (html/pdf/json/csv) or as target lists for active testing tools."""
    if fmt not in ("json", "html", "pdf", "csv", "targets", "burp"):
        raise typer.BadParameter("choose html, pdf, json, csv, targets or burp", param_hint="--format")
    with Session(_open(db)) as session:
        try:
            data = scan_to_dict(session, scan_id)
        except ValueError as e:
            raise typer.BadParameter(str(e), param_hint="--scan-id")
    base = f"apexrecon-{data['meta']['target']}-scan{scan_id}"
    if fmt == "targets":
        stem = (out or Path(base)).with_suffix("")
        hosts_txt, ips_txt = render_targets(data)
        Path(f"{stem}-hosts.txt").write_text(hosts_txt)
        Path(f"{stem}-ips.txt").write_text(ips_txt)
        console.print(f"[green]Wrote[/] {stem}-hosts.txt ({len(hosts_txt.splitlines())} hosts) and {stem}-ips.txt "
                      f"({len(ips_txt.splitlines())} IPs, CDN addresses excluded)")
        console.print("[dim]Use only against assets you are authorized to test, e.g. nmap -iL " + f"{stem}-ips.txt[/]")
        return
    path = out or Path(f"{base}.{'json' if fmt == 'burp' else fmt}")
    if fmt == "json":
        path.write_text(render_json(data))
    elif fmt == "html":
        path.write_text(render_html(data))
    elif fmt == "csv":
        path.write_text(render_csv(data))
    elif fmt == "burp":
        path.write_text(render_burp(data))
    else:
        try:
            render_pdf(render_html(data), path)
        except RuntimeError as e:
            console.print(f"[bold red]{escape(str(e))}[/]")
            raise typer.Exit(code=1)
    console.print(f"[green]Wrote[/] {path}")


@app.command()
def dorks(target: Annotated[str, typer.Option("--target", "-t")]) -> None:
    """Print the search dorks ApexRecon uses, with links for manual use (no API key needed)."""
    domain = normalize_domain(target)
    t = Table(title=f"Search dorks for {domain}")
    for col in ("Risk", "Category", "Query", "Search link"):
        t.add_column(col, overflow="fold")
    for cat, risk, q in dorks_for(domain):
        t.add_row(_risk(risk), cat, q, search_link(q))
    console.print(t)
