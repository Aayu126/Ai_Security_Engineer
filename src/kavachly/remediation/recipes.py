"""
Deterministic, rule-based code rewrite recipes.
"""

from __future__ import annotations

import re
from typing import Optional, Tuple


class RecipeRegistry:
    """
    Executes specific, audited remediation recipes.
    """

    @classmethod
    def apply_recipe(cls, recipe_id: str, original_content: str, line_number: int) -> Tuple[bool, str]:
        """
        Apply a deterministic recipe to content.
        Returns (success: bool, patched_content: str).
        """
        lines = original_content.splitlines(keepends=True)
        if line_number <= 0 or line_number > len(lines):
            return False, original_content

        target_line_idx = line_number - 1
        target_line = lines[target_line_idx]

        # 1. Subprocess shell=True -> shell=False
        if recipe_id == "RECIPE-SUBPROCESS-SHELL-FALSE":
            if "shell=True" in target_line:
                lines[target_line_idx] = target_line.replace("shell=True", "shell=False")
                return True, "".join(lines)

        # 2. yaml.load -> yaml.safe_load
        elif recipe_id == "RECIPE-YAML-SAFE-LOAD":
            if "yaml.load(" in target_line:
                lines[target_line_idx] = target_line.replace("yaml.load(", "yaml.safe_load(")
                return True, "".join(lines)

        # 3. hashlib weak hash -> hashlib.sha256
        elif recipe_id == "RECIPE-HASH-SHA256":
            modified = target_line
            if "hashlib.md5(" in modified:
                modified = modified.replace("hashlib.md5(", "hashlib.sha256(")
            if "hashlib.sha1(" in modified:
                modified = modified.replace("hashlib.sha1(", "hashlib.sha256(")
            if modified != target_line:
                lines[target_line_idx] = modified
                return True, "".join(lines)

        # 4. debug=True -> debug=False
        elif recipe_id == "RECIPE-DEBUG-FALSE":
            if "debug=True" in target_line:
                lines[target_line_idx] = target_line.replace("debug=True", "debug=False")
                return True, "".join(lines)

        # 5. verify=False -> verify=True
        elif recipe_id == "RECIPE-VERIFY-TRUE":
            if "verify=False" in target_line:
                lines[target_line_idx] = target_line.replace("verify=False", "verify=True")
                return True, "".join(lines)

        return False, original_content
