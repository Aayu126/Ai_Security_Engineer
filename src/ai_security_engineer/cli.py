"""
Command Line Interface for AI Security Engineer.
Local-first, privacy-respecting Application Security Auditing CLI.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import time
from typing import Optional

import click
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from ai_security_engineer import __version__
from ai_security_engineer.config import ConfigLoader, AISecurityEngineerConfig
from ai_security_engineer.core.models import Category, Finding, Location, ScanResult, Severity
from ai_security_engineer.detection.tech import TechDetector
from ai_security_engineer.filesystem.walker import HardenedWalker

console = Console()
error_console = Console(stderr=True)


BANNER = rf"""
[bold cyan]    _    ___   ____                           _ _         [/bold cyan]
[bold cyan]   / \  |_ _| / ___|  ___  ___ _   _ _ __(_) |_ _   _     [/bold cyan]
[bold cyan]  / _ \  | |  \___ \ / _ \/ __| | | | '__| | __| | | |    [/bold cyan]
[bold cyan] / ___ \ | |   ___) |  __/ (__| |_| | |  | | |_| |_| |    [/bold cyan]
[bold cyan]/_/   \_\___| |____/ \___|\___|\__,_|_|  |_|\__|\__, |    [/bold cyan]
[bold cyan]                                                |___/     [/bold cyan]
[bold cyan]               E N G I N E E R                            [/bold cyan]
 [bold green]🛡️  Local-First Application Security Auditing CLI v{__version__}[/bold green]
 [dim]Zero-telemetry • Untrusted-safe • Approval-based remediation[/dim]
"""


@click.group(invoke_without_command=True)
@click.option("--version", "-v", is_flag=True, help="Show AI Security Engineer version and exit.")
@click.pass_context
def main(ctx: click.Context, version: bool) -> int:
    """AI Security Engineer: Local-First Application Security Auditing CLI."""
    if version:
        console.print(f"[bold cyan]AI Security Engineer[/bold cyan] version [bold green]{__version__}[/bold green]")
        return 0
    if ctx.invoked_subcommand is None:
        console.print(BANNER)
        console.print(ctx.get_help())
        return 0
    return 0


@main.command()
@click.argument("target", default=".", type=click.Path(exists=True, file_okay=True, dir_okay=True))
@click.option(
    "--severity",
    "-s",
    type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], case_sensitive=False),
    default="LOW",
    help="Minimum severity threshold to report (default: LOW).",
)
@click.option(
    "--format",
    "-f",
    type=click.Choice(["table", "json", "sarif", "markdown"], case_sensitive=False),
    default="table",
    help="Output format: table, json, sarif, or markdown (default: table).",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(writable=True, dir_okay=False),
    help="Optional file path to write scan output.",
)
@click.option(
    "--fail-on",
    type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], case_sensitive=False),
    default="HIGH",
    help="Exit with code 1 if findings at or above this severity are found (default: HIGH).",
)
@click.option(
    "--config",
    "-c",
    type=click.Path(exists=True, dir_okay=False),
    help="Path to custom .ai_security_engineer.yaml configuration file.",
)
@click.option(
    "--allow-repo-config",
    is_flag=True,
    default=False,
    help="Allow loading repository-level .ai_security_engineer.yaml (security controls and AI overrides remain locked).",
)
@click.option(
    "--fix",
    is_flag=True,
    help="Interactively prompt to apply verified remediations.",
)
def scan(
    target: str,
    severity: str,
    format: str,
    output: Optional[str],
    fail_on: str,
    config: Optional[str],
    allow_repo_config: bool,
    fix: bool,
) -> None:
    """Audit a local repository or file for security vulnerabilities."""
    target_path = Path(target).resolve()
    config_file = Path(config).resolve() if config else None

    cfg = ConfigLoader.load(
        config_path=config_file,
        allow_repo_config=allow_repo_config,
        scan_root=target_path,
    )
    # CLI options take precedence over config file
    min_sev = Severity(severity)
    fail_threshold = Severity(fail_on) if fail_on != "NONE" else None

    if format == "table":
        console.print(BANNER)
        console.print(f"[bold]Target:[/bold] [yellow]{target_path}[/yellow]")
        console.print(f"[dim]Threshold: {min_sev.value} | Fail-On: {fail_on}[/dim]\n")
        if cfg.repo_config_detected and not cfg.repo_config_loaded:
            console.print("[dim yellow]Notice: Untrusted .ai_security_engineer.yaml in repository was ignored for security (use --config or --allow-repo-config to load).[/dim yellow]\n")

    start_time = time.perf_counter()
    walker = HardenedWalker(
        root=target_path,
        max_file_size=cfg.max_file_size_bytes,
        ignored_dirs=cfg.ignored_paths,
    )
    files = list(walker.walk())

    from ai_security_engineer.core.engine import AuditEngine
    engine = AuditEngine(config=cfg)
    result = engine.run(target=target_path, files=files)

    elapsed = time.perf_counter() - start_time
    result.update_stats(
        duration_seconds=elapsed,
        files_scanned=len(files),
        files_skipped=len(walker.warnings),
    )

    # Filter findings based on minimum severity
    filtered_findings = [f for f in result.findings if f.severity >= min_sev]
    result.findings = filtered_findings

    # Optional interactive remediation
    if fix and result.findings:
        from ai_security_engineer.remediation.engine import RemediationEngine
        rem_engine = RemediationEngine()
        rem_engine.apply_interactive(result.findings, target_root=target_path)

    # Output formatting
    if format == "json":
        json_output = json.dumps(result.to_dict(), indent=2)
        if output:
            Path(output).write_text(json_output, encoding="utf-8")
            console.print(f"[green]Report saved to {output}[/green]")
        else:
            print(json_output)
    elif format == "sarif":
        sarif_output = json.dumps(result.to_sarif(), indent=2)
        if output:
            Path(output).write_text(sarif_output, encoding="utf-8")
            console.print(f"[green]SARIF report saved to {output}[/green]")
        else:
            print(sarif_output)
    elif format == "markdown":
        md_output = result.to_markdown()
        if output:
            Path(output).write_text(md_output, encoding="utf-8")
            console.print(f"[green]Markdown report saved to {output}[/green]")
        else:
            print(md_output)
    else:
        from ai_security_engineer.core.reporter import RichReporter
        RichReporter.print_scan_summary(result)
        if output:
            Path(output).write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
            console.print(f"\n[green]JSON results also written to {output}[/green]")

    # Exit code determination for CI/CD gates
    if fail_threshold is not None:
        blocking_findings = [f for f in result.findings if f.severity >= fail_threshold]
        if blocking_findings:
            if format == "table":
                console.print(
                    Panel(
                        f"[bold red]❌ Security Quality Gate Failed[/bold red]\n\n"
                        f"Found [bold red]{len(blocking_findings)}[/bold red] finding(s) with severity at or above [bold]{fail_threshold.value}[/bold].\n"
                        f"[dim]Please resolve these security issues before deploying your application to production.[/dim]",
                        title="Deployment Gate",
                        border_style="red",
                    )
                )
            sys.exit(1)
        elif format == "table" and result.findings:
            console.print(
                Panel(
                    f"[bold green]✔ Security Quality Gate Passed[/bold green]\n\n"
                    f"No findings reached or exceeded the [bold]{fail_threshold.value}[/bold] severity threshold.",
                    title="Deployment Gate",
                    border_style="green",
                )
            )

    sys.exit(0)


@main.command()
@click.argument("target", default=".", type=click.Path(exists=True, file_okay=True, dir_okay=True))
def detect(target: str) -> None:
    """Analyze and display detected technologies, frameworks, and lockfiles."""
    target_path = Path(target).resolve()
    console.print(BANNER)
    console.print(f"[bold]Analyzing technology stack for:[/bold] [yellow]{target_path}[/yellow]\n")

    walker = HardenedWalker(root=target_path)
    sample_files = list(walker.walk())

    stack = TechDetector.detect(root=target_path, sample_files=sample_files)

    table = Table(title="Technology & Ecosystem Stack", show_header=True, header_style="bold cyan")
    table.add_column("Category", style="dim", width=20)
    table.add_column("Detected Components", style="bold green")

    supported_locks = [l for l in stack.lockfiles if any(l.startswith(s) for s in {"requirements.txt", "package-lock.json"})]
    unsupported_locks = [l for l in stack.lockfiles if not any(l.startswith(s) for s in {"requirements.txt", "package-lock.json"})]

    table.add_row("Languages", escape(", ".join(stack.languages)) if stack.languages else "None detected")
    table.add_row("Supported Lockfiles", escape(", ".join(supported_locks)) if supported_locks else "[dim]None (Supported: requirements.txt, package-lock.json)[/dim]")
    if unsupported_locks:
        table.add_row("Unsupported Lockfiles", f"[yellow]{escape(', '.join(unsupported_locks))}[/yellow] (SCA parser planned)")
    table.add_row("Containerization", "Docker detected" if stack.has_docker else "None")
    table.add_row("CI/CD Workflows", "GitHub Actions / GitLab CI" if stack.has_ci_cd else "None")
    table.add_row("Scanned Files", str(len(sample_files)))

    console.print(table)


@main.command()
def rules() -> None:
    """List all registered security rules and their CWE mappings."""
    from ai_security_engineer.core.engine import AuditEngine
    engine = AuditEngine()
    registered_rules = engine.get_all_rules()

    console.print(BANNER)
    table = Table(title="AI Security Engineer Security Rule Catalog", show_header=True, header_style="bold cyan")
    table.add_column("Rule ID", style="bold yellow", width=14)
    table.add_column("Category", width=12)
    table.add_column("Severity", width=10)
    table.add_column("Title", style="bold white")
    table.add_column("CWE", style="dim", width=10)

    for r in registered_rules:
        sev_color = {
            Severity.CRITICAL: "[bold red]CRITICAL[/bold red]",
            Severity.HIGH: "[red]HIGH[/red]",
            Severity.MEDIUM: "[yellow]MEDIUM[/yellow]",
            Severity.LOW: "[blue]LOW[/blue]",
            Severity.INFO: "[green]INFO[/green]",
        }.get(r.severity, r.severity.value)

        table.add_row(r.rule_id, r.category.value, sev_color, r.title, r.cwe)

    console.print(table)


@main.command()
def doctor() -> None:
    """Run environment, scanner, and diagnostic health checks."""
    import platform
    import shutil
    import subprocess
    import urllib.request
    from ai_security_engineer.core.engine import AuditEngine

    console.print(BANNER)
    console.print("[bold cyan]Running AI Security Engineer Doctor Diagnostics...[/bold cyan]\n")

    table = Table(title="Diagnostic Health Check", show_header=True, header_style="bold cyan")
    table.add_column("Component", style="bold white", width=24)
    table.add_column("Status", width=14)
    table.add_column("Details", style="dim")

    # 1. Python Environment
    py_ver = platform.python_version()
    if sys.version_info >= (3, 11):
        table.add_row("Python Runtime", "[bold green]✔ PASS[/bold green]", f"v{py_ver} ({platform.system()} {platform.machine()})")
    else:
        table.add_row("Python Runtime", "[bold red]✘ FAIL[/bold red]", f"v{py_ver} (Requires Python >= 3.11)")

    # 2. Git Binary
    git_path = shutil.which("git")
    if git_path:
        try:
            res = subprocess.run(["git", "--version"], capture_output=True, text=True, check=True, timeout=3.0)
            table.add_row("Git Binary", "[bold green]✔ PASS[/bold green]", res.stdout.strip())
        except Exception:
            table.add_row("Git Binary", "[bold yellow]⚠ WARN[/bold yellow]", "Git installed but version check failed or timed out")
    else:
        table.add_row("Git Binary", "[bold yellow]⚠ OPTIONAL[/bold yellow]", "Git not found in PATH (some VCS heuristics disabled)")

    # 3. Scanner Health Checks
    engine = AuditEngine()
    scanner_names = [s.__class__.__name__ for s in engine.scanners]
    all_rules = engine.get_all_rules()

    if "SecretsScanner" in scanner_names:
        table.add_row("Secrets Scanner", "[bold green]✔ READY[/bold green]", "Curated regex & Shannon entropy engine active")
    else:
        table.add_row("Secrets Scanner", "[bold red]✘ MISSING[/bold red]", "Failed to load secrets module")

    if "SASTScanner" in scanner_names:
        table.add_row("SAST Scanner", "[bold green]✔ READY[/bold green]", "Python AST & static pattern visitors active")
    else:
        table.add_row("SAST Scanner", "[bold red]✘ MISSING[/bold red]", "Failed to load SAST module")

    if "SCAScanner" in scanner_names:
        table.add_row("SCA Scanner", "[bold green]✔ READY[/bold green]", "Static lockfile parsers & offline advisory DB active")
        from ai_security_engineer.scanners.sca.advisory_db import AdvisoryDatabase
        adv_meta = AdvisoryDatabase.get_metadata()
        table.add_row(
            "SCA Advisory DB",
            "[bold yellow]⚠ LIMITED[/bold yellow]",
            f"{adv_meta['total_advisories']} curated advisories ({', '.join(adv_meta['supported_ecosystems'])}); offline subset only",
        )
    else:
        table.add_row("SCA Scanner", "[bold red]✘ MISSING[/bold red]", "Failed to load SCA module")

    table.add_row("Rule Catalog", "[bold green]✔ LOADED[/bold green]", f"{len(all_rules)} security rules registered")

    # 4. Local AI Service (Optional)
    try:
        req = urllib.request.Request("http://localhost:11434/api/tags", method="GET")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=0.8) as resp:
            if resp.status == 200:
                table.add_row("Local AI (Ollama)", "[bold green]✔ DETECTED[/bold green]", "Local Ollama service running on port 11434")
            else:
                table.add_row("Local AI (Ollama)", "[dim]○ DISABLED[/dim]", "Service reachable with non-200 status")
    except Exception:
        table.add_row("Local AI (Ollama)", "[dim]○ OFFLINE[/dim]", "Offline (optional - AI Security Engineer works 100% offline)")

    # 5. Workspace Permissions
    try:
        test_file = Path(".aisec_perm_test.tmp")
        test_file.write_text("test", encoding="utf-8")
        test_file.unlink()
        table.add_row("Filesystem I/O", "[bold green]✔ PASS[/bold green]", "Read/write permissions verified")
    except Exception as e:
        table.add_row("Filesystem I/O", "[bold red]✘ FAIL[/bold red]", f"Permission error: {e}")

    console.print(table)
    console.print("\n[bold green]System health check complete. AI Security Engineer is ready for local audits.[/bold green]")


@main.command()
@click.argument("rule_id")
@click.option("--ai", is_flag=True, help="Attempt to use local Ollama LLM for extended explanation.")
def explain(rule_id: str, ai: bool) -> None:
    """Provide a comprehensive security explanation for a rule or vulnerability."""
    from ai_security_engineer.ai.explainer import AIExplainer
    from ai_security_engineer.core.models import Category, Confidence, Finding, Location, Severity

    # Mock finding wrapper for the requested rule
    finding = Finding(
        rule_id=rule_id.upper(),
        title=f"Security Rule {rule_id.upper()}",
        description="",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(file_path="", line_start=1),
        cwe="CWE",
    )

    explanation = AIExplainer.explain(finding=finding, enable_ai=ai)
    console.print(BANNER)
    console.print(
        Panel(
            escape(explanation),
            title=f"[bold cyan]Security Explanation: {escape(rule_id.upper())}[/bold cyan]",
            border_style="cyan",
        )
    )


@main.command()
@click.argument("target", default=".", type=click.Path(exists=True, file_okay=True, dir_okay=True))
@click.option("--dry-run", is_flag=True, help="Preview proposed diffs without applying any modifications.")
@click.option("--yes", "-y", is_flag=True, help="Apply all validated fixes non-interactively without prompting.")
def fix(target: str, dry_run: bool, yes: bool) -> None:
    """Interactively preview and apply verified security remediations."""
    target_path = Path(target).resolve()
    console.print(BANNER)
    console.print(f"[bold]Auditing and remediating:[/bold] [yellow]{target_path}[/yellow]\n")

    walker = HardenedWalker(root=target_path)
    files = list(walker.walk())

    from ai_security_engineer.core.engine import AuditEngine
    engine = AuditEngine()
    result = engine.run(target=target_path, files=files)

    actionable = [f for f in result.findings if f.remediation and f.remediation.can_auto_fix]
    if not actionable:
        console.print("[bold green]✔ No automated remediation needed. All checks passed or require manual refactoring.[/bold green]")
        return

    if dry_run:
        from ai_security_engineer.remediation.diff import DiffViewer
        from ai_security_engineer.remediation.recipes import RecipeRegistry
        console.print(f"[bold yellow]DRY RUN MODE: Displaying {len(actionable)} proposed remediations:[/bold yellow]\n")
        for f in actionable:
            raw_path = Path(f.location.file_path)
            file_path = (target_path / raw_path).resolve() if not raw_path.is_absolute() else raw_path.resolve()
            try:
                if not file_path.is_relative_to(target_path):
                    continue
            except (ValueError, RuntimeError):
                continue

            if file_path.is_file():
                orig = file_path.read_text(encoding="utf-8")
                _, patched = RecipeRegistry.apply_recipe(f.remediation.recipe_id, orig, f.location.line_start)
                diff = DiffViewer.generate_unified_diff(orig, patched, f.location.file_path)
                console.print(f"[bold cyan]Diff for {f.location.file_path} ({f.rule_id}):[/bold cyan]")
                DiffViewer.display_diff(diff)
        return

    from ai_security_engineer.remediation.engine import RemediationEngine
    rem_engine = RemediationEngine()
    rem_engine.apply_interactive(result.findings, target_root=target_path, non_interactive=yes)


if __name__ == "__main__":
    sys.exit(main())
