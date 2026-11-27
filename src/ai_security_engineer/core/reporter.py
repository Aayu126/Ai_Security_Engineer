"""
Terminal output formatter using Rich for clean, beautiful security reports.
"""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from ai_security_engineer.core.models import Finding, ScanResult, Severity

console = Console()

SEVERITY_STYLES = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
    Severity.INFO: "dim white",
}

BORDER_STYLES = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


class RichReporter:
    """Format and render audit findings cleanly in the terminal."""

    @classmethod
    def print_scan_summary(cls, result: ScanResult) -> None:
        """Render complete audit findings and summary card."""
        safe_target = escape(str(result.target))
        console.print(f"[bold]Scan Completed:[/bold] [cyan]{safe_target}[/cyan]")
        console.print(f"[dim]Duration: {result.stats.duration_seconds}s | Files: {result.stats.files_scanned}[/dim]\n")

        if not result.findings:
            console.print(
                Panel(
                    "[bold green]✔ No security vulnerabilities or leaked secrets detected![/bold green]\n"
                    "[dim]Your codebase passed all enabled AI Security Engineer audit checks.[/dim]",
                    border_style="green",
                    title="Audit Verdict",
                )
            )
            return

        # Display findings list
        for idx, finding in enumerate(result.findings, start=1):
            sev_badge = f"[{SEVERITY_STYLES[finding.severity]}] {finding.severity.value} [/{SEVERITY_STYLES[finding.severity]}]"
            safe_title = escape(finding.title)
            safe_rule_id = escape(finding.rule_id)
            title = f"{sev_badge} [bold white]{safe_title}[/bold white] [dim]({safe_rule_id})[/dim]"

            safe_file_path = escape(finding.location.file_path)
            safe_cat = escape(finding.category.value)
            safe_conf = escape(finding.confidence.value)
            safe_desc = escape(finding.description)

            body = (
                f"[bold]File:[/bold] [yellow]{safe_file_path}[/yellow]:[bold]{finding.location.line_start}[/bold]\n"
                f"[bold]Category:[/bold] {safe_cat} | [bold]Confidence:[/bold] {safe_conf}"
            )
            if finding.cwe:
                body += f" | [bold]CWE:[/bold] {escape(finding.cwe)}"

            body += f"\n[dim]{safe_desc}[/dim]"

            if finding.location.snippet:
                syntax = Syntax(
                    finding.location.snippet,
                    "python",
                    theme="monokai",
                    line_numbers=False,
                )
                panel_content = Table.grid(padding=1)
                panel_content.add_row(body)
                panel_content.add_row(syntax)
                if finding.remediation:
                    safe_fix = escape(finding.remediation.description)
                    panel_content.add_row(f"[bold green]Suggested Fix:[/bold green] {safe_fix}")
                console.print(Panel(panel_content, title=title, border_style=BORDER_STYLES.get(finding.severity, "cyan")))
            else:
                if finding.remediation:
                    safe_fix = escape(finding.remediation.description)
                    body += f"\n[bold green]Suggested Fix:[/bold green] {safe_fix}"
                console.print(Panel(body, title=title, border_style=BORDER_STYLES.get(finding.severity, "cyan")))

        # Summary statistics table
        summary_table = Table(title="Security Audit Summary", show_header=True, header_style="bold cyan")
        summary_table.add_column("Severity", justify="left")
        summary_table.add_column("Findings Count", justify="right")

        for sev in Severity:
            count = result.stats.severity_counts.get(sev.value, 0)
            if count > 0:
                summary_table.add_row(
                    f"[{SEVERITY_STYLES[sev]}] {sev.value} [/{SEVERITY_STYLES[sev]}]",
                    f"[bold]{count}[/bold]"
                )

        summary_table.add_row("[bold white]Total Findings[/bold white]", f"[bold]{result.stats.total_findings}[/bold]")
        console.print(summary_table)
