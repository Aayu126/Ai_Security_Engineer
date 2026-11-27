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

SEVERITY_ICONS = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "⚪",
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
        console.print(f"[bold]Scan Target:[/bold] [cyan]{safe_target}[/cyan]")
        console.print(f"[dim]Duration: {result.stats.duration_seconds}s | Files Scanned: {result.stats.files_scanned}[/dim]\n")

        if not result.findings:
            console.print(
                Panel(
                    "[bold green]✔ All Clear: No security vulnerabilities or leaked secrets detected![/bold green]\n\n"
                    "[dim]Your codebase passed all enabled security audit checks.[/dim]",
                    border_style="green",
                    title="Audit Verdict",
                )
            )
            return

        # Display findings list with clear, easy-to-read sections
        for idx, finding in enumerate(result.findings, start=1):
            icon = SEVERITY_ICONS.get(finding.severity, "•")
            sev_badge = f"[{SEVERITY_STYLES[finding.severity]}] {finding.severity.value} [/{SEVERITY_STYLES[finding.severity]}]"
            safe_title = escape(finding.title)
            safe_rule_id = escape(finding.rule_id)
            title = f"{icon} {sev_badge} [bold white]{safe_title}[/bold white]"

            safe_file_path = escape(finding.location.file_path)
            safe_cat = escape(finding.category.value)
            safe_conf = escape(finding.confidence.value)
            safe_desc = escape(finding.description)

            grid = Table.grid(padding=(0, 1))
            grid.add_column(style="bold cyan", width=14)
            grid.add_column()

            grid.add_row("📍 Location:", f"[yellow]{safe_file_path}[/yellow]:[bold]{finding.location.line_start}[/bold]")
            grid.add_row("⚠️ Issue:", safe_desc)

            if finding.location.snippet:
                syntax = Syntax(
                    finding.location.snippet,
                    "python",
                    theme="monokai",
                    line_numbers=False,
                )
                grid.add_row("🔍 Code:", syntax)

            if finding.remediation:
                safe_fix = escape(finding.remediation.description)
                grid.add_row("💡 How to Fix:", f"[bold green]{safe_fix}[/bold green]")

            # Clean metadata footer
            meta_items = [f"Rule: {safe_rule_id}", f"Category: {safe_cat}", f"Confidence: {safe_conf}"]
            if finding.cwe:
                meta_items.append(f"CWE: {escape(finding.cwe)}")
            grid.add_row("🏷️ Details:", f"[dim]{' • '.join(meta_items)}[/dim]")

            console.print(Panel(grid, title=title, border_style=BORDER_STYLES.get(finding.severity, "cyan")))

        # Summary statistics table
        summary_table = Table(title="📊 Security Audit Summary", show_header=True, header_style="bold cyan")
        summary_table.add_column("Severity Level", justify="left")
        summary_table.add_column("Findings", justify="right")

        for sev in Severity:
            count = result.stats.severity_counts.get(sev.value, 0)
            if count > 0:
                icon = SEVERITY_ICONS.get(sev, "•")
                summary_table.add_row(
                    f"{icon} [{SEVERITY_STYLES[sev]}] {sev.value} [/{SEVERITY_STYLES[sev]}]",
                    f"[bold]{count}[/bold]"
                )

        summary_table.add_row("[bold white]Total Findings[/bold white]", f"[bold]{result.stats.total_findings}[/bold]")
        console.print(summary_table)

        # Helpful, simple Next Steps guide
        console.print(
            Panel(
                "[bold cyan]💡 Quick Next Steps:[/bold cyan]\n"
                "  • [bold yellow]ai-security-engineer fix[/bold yellow] : Interactively preview and apply automated fixes.\n"
                "  • [bold yellow]ai-security-engineer explain <RULE_ID>[/bold yellow] : Get a simple, step-by-step explanation for any rule.\n"
                "  • [bold yellow]ai-security-engineer scan . --format markdown -o report.md[/bold yellow] : Export a report for your team.",
                border_style="cyan",
                title="Action Plan",
            )
        )

