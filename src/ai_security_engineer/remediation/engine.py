"""
Approval-based remediation engine.
Safely displays diffs, requests user confirmation, and applies patches atomically with rollback.
"""

from __future__ import annotations

import ast
import os
from pathlib import Path
import stat
import tempfile
from typing import List, Optional

import click
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel

from ai_security_engineer.core.models import Finding
from ai_security_engineer.remediation.backup import BackupManager
from ai_security_engineer.remediation.diff import DiffViewer
from ai_security_engineer.remediation.recipes import RecipeRegistry

console = Console()


class RemediationEngine:
    """
    Coordinates safe, interactive code fixes.
    """

    @classmethod
    def validate_syntax(cls, file_path: Path, new_content: str) -> bool:
        """
        Verify that modified code remains syntactically valid before committing to disk.
        """
        if file_path.suffix.lower() == ".py":
            try:
                ast.parse(new_content, filename=str(file_path))
                return True
            except SyntaxError:
                return False
        return True

    @classmethod
    def apply_patch_atomically(cls, file_path: Path, new_content: str) -> bool:
        """
        Write new content atomically using a temporary file and os.replace (KAV-SEC-12).
        Guarantees:
        1. File integrity against abrupt crashes or interruptions.
        2. Preserves original POSIX file mode / permission bits.
        3. Cleans up dangling temporary files on failure.
        """
        parent_dir = file_path.parent
        temp_path: Optional[Path] = None
        try:
            # 1. Capture original file permission bits if file exists
            original_mode = None
            if file_path.is_file():
                try:
                    original_mode = stat.S_IMODE(file_path.stat().st_mode)
                except OSError:
                    pass

            with tempfile.NamedTemporaryFile("w", dir=parent_dir, delete=False, encoding="utf-8") as temp_file:
                temp_file.write(new_content)
                temp_file.flush()
                temp_path = Path(temp_file.name)

            # 2. Preserve permissions onto temporary file before atomic swap
            if original_mode is not None:
                try:
                    os.chmod(temp_path, original_mode)
                except OSError:
                    pass

            # 3. Perform atomic replacement
            temp_path.replace(file_path)

            # 4. Re-enforce permissions post-replacement (cross-filesystem safety)
            if original_mode is not None:
                try:
                    os.chmod(file_path, original_mode)
                except OSError:
                    pass

            return True
        except OSError:
            # Clean up temporary file to prevent leaving partial or orphaned files on disk
            if temp_path and temp_path.exists():
                try:
                    temp_path.unlink()
                except OSError:
                    pass
            return False

    def apply_interactive(
        self,
        findings: List[Finding],
        target_root: Optional[Path] = None,
        non_interactive: bool = False,
    ) -> int:
        """
        Loop through actionable findings, display unified diffs, and prompt user for approval.
        Returns the number of successfully applied fixes.
        """
        actionable_findings = [f for f in findings if f.remediation and f.remediation.can_auto_fix]

        if not actionable_findings:
            console.print("[dim]No automated remediation recipes available for these findings.[/dim]")
            return 0

        console.print(f"\n[bold cyan]Found {len(actionable_findings)} actionable findings with automated fixes.[/bold cyan]\n")
        applied_count = 0

        resolved_root: Optional[Path] = target_root.resolve() if target_root else None

        for finding in actionable_findings:
            recipe = finding.remediation
            if not recipe:
                continue

            raw_path = Path(finding.location.file_path)

            # KAV-SEC-03: Security controls against path traversal and symlink escapes
            if resolved_root:
                if raw_path.is_absolute():
                    file_path = raw_path.resolve()
                else:
                    file_path = (resolved_root / raw_path).resolve()

                # Strict root containment verification
                try:
                    if not file_path.is_relative_to(resolved_root):
                        console.print(f"[bold red]❌ Security Alert: Rejected fix for '{finding.location.file_path}' (path escapes project root).[/bold red]")
                        continue
                except (ValueError, RuntimeError):
                    continue

                # Symlink escape verification
                if file_path.is_symlink():
                    try:
                        resolved_target = file_path.resolve()
                        if not resolved_target.is_relative_to(resolved_root):
                            console.print(f"[bold red]❌ Security Alert: Rejected fix for '{finding.location.file_path}' (symlink targets outside project root).[/bold red]")
                            continue
                    except (ValueError, RuntimeError, OSError):
                        continue
            else:
                file_path = raw_path.resolve()

            if not file_path.is_file():
                continue

            try:
                original_content = file_path.read_text(encoding="utf-8")
            except (OSError, PermissionError):
                continue

            success, patched_content = RecipeRegistry.apply_recipe(
                recipe_id=recipe.recipe_id,
                original_content=original_content,
                line_number=finding.location.line_start,
            )

            if not success or patched_content == original_content:
                continue

            diff_text = DiffViewer.generate_unified_diff(
                original_content=original_content,
                modified_content=patched_content,
                filename=finding.location.file_path,
            )

            # Display proposal card and diff
            safe_title = escape(finding.title)
            safe_rule = escape(finding.rule_id)
            safe_file = escape(finding.location.file_path)
            safe_rec_title = escape(recipe.title)
            safe_rec_desc = escape(recipe.description)
            console.print(
                Panel(
                    f"[bold white]{safe_title}[/bold white] ({safe_rule})\n"
                    f"[bold]File:[/bold] [yellow]{safe_file}[/yellow]:[bold]{finding.location.line_start}[/bold]\n"
                    f"[bold green]Recipe:[/bold green] {safe_rec_title}\n"
                    f"[dim]{safe_rec_desc}[/dim]",
                    title="Proposed Security Remediation",
                    border_style="green",
                )
            )
            DiffViewer.display_diff(diff_text)

            # Human Approval Gate
            should_apply = False
            if non_interactive:
                should_apply = True
            else:
                should_apply = click.confirm(
                    f"Apply this fix to {finding.location.file_path}?",
                    default=False,
                )

            if should_apply:
                # Re-verify path containment immediately before modification (TOCTOU protection)
                if resolved_root:
                    try:
                        if not file_path.resolve().is_relative_to(resolved_root):
                            console.print(f"[bold red]❌ Aborted: Target path changed between validation and write for {file_path.name}.[/bold red]")
                            continue
                    except (ValueError, RuntimeError):
                        continue

                # 1. Pre-validation of syntax
                if not self.validate_syntax(file_path, patched_content):
                    console.print(f"[bold red]❌ Aborted: Remediation would introduce a syntax error in {file_path.name}.[/bold red]")
                    continue

                # 2. Safety snapshot
                backup_path = BackupManager.create_backup(file_path)

                # 3. Atomic write
                write_success = self.apply_patch_atomically(file_path, patched_content)
                if write_success:
                    console.print(f"[bold green]✔ Successfully patched {file_path.name} (Backup: {backup_path.name})[/bold green]\n")
                    applied_count += 1
                else:
                    # Rollback
                    BackupManager.restore_backup(backup_path, file_path)
                    console.print(f"[bold red]❌ Write failed. Rolled back {file_path.name} from backup.[/bold red]\n")
            else:
                console.print(f"[dim]Skipped {file_path.name}.[/dim]\n")

        console.print(f"[bold cyan]Remediation complete. Applied {applied_count}/{len(actionable_findings)} fixes.[/bold cyan]")
        return applied_count
