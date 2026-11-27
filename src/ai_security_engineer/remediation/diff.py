"""
Unified diff generation and terminal colorization for proposed remediations.
"""

from __future__ import annotations

import difflib
from typing import List
from rich.console import Console
from rich.syntax import Syntax

console = Console()


class DiffViewer:
    """
    Computes and formats clean unified diffs.
    """

    @classmethod
    def generate_unified_diff(
        cls,
        original_content: str,
        modified_content: str,
        filename: str = "target_file",
    ) -> str:
        """Generate standard unified diff text."""
        original_lines = original_content.splitlines(keepends=True)
        modified_lines = modified_content.splitlines(keepends=True)

        diff = difflib.unified_diff(
            original_lines,
            modified_lines,
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
            lineterm="",
        )
        return "".join(diff)

    @classmethod
    def display_diff(cls, diff_text: str) -> None:
        """Render diff in terminal with syntax coloring."""
        if not diff_text.strip():
            console.print("[dim]No diff changes.[/dim]")
            return

        syntax = Syntax(diff_text, "diff", theme="monokai", line_numbers=True)
        console.print(syntax)
