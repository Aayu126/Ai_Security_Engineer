"""
Boundary-enforcing, symlink-safe directory walker.

Guarantees:
1. No path traversal outside the scan root (anti-symlink escape).
2. Protection against directory recursion bombs / circular symlinks.
3. Skip binary files, oversized files, and VCS/vendor directories.
4. Graceful handling of permission errors and unreadable entries.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Callable, Generator, List, Optional, Set, Tuple

from ai_security_engineer.filesystem.detector import DEFAULT_MAX_FILE_SIZE_BYTES, is_binary_file, is_safe_file_size

DEFAULT_IGNORED_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "vendor",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".tox",
    ".nox",
    ".idea",
    ".vscode",
    "dist",
    "build",
    "target",
    "bin",
    "obj",
    ".ai_security_engineer_cache",
    ".aisec_cache",
    ".kavachly_cache",
}

DEFAULT_IGNORED_FILES: Set[str] = {
    ".DS_Store",
    "Thumbs.db",
    "package-lock.json.bak",
}


class HardenedWalker:
    """
    Secure file crawler for untrusted codebases.
    """

    def __init__(
        self,
        root: Path,
        max_file_size: int = DEFAULT_MAX_FILE_SIZE_BYTES,
        max_depth: int = 35,
        follow_symlinks: bool = False,
        ignored_dirs: Optional[Set[str]] = None,
        ignored_files: Optional[Set[str]] = None,
    ) -> None:
        self.raw_root = root
        self.root = root.resolve()
        self.max_file_size = max_file_size
        self.max_depth = max_depth
        self.follow_symlinks = follow_symlinks
        self.ignored_dirs = set(ignored_dirs) if ignored_dirs is not None else set(DEFAULT_IGNORED_DIRS)
        self.ignored_files = set(ignored_files) if ignored_files is not None else set(DEFAULT_IGNORED_FILES)
        self.warnings: List[str] = []

    def is_safe_target_path(self, target_path: Path) -> bool:
        """
        Verify target path does not escape the canonical scan root.
        Mitigates directory traversal (CWE-22 / CWE-59).
        """
        try:
            resolved = target_path.resolve()
            # In Python 3.9+, is_relative_to verifies the prefix path
            return resolved.is_relative_to(self.root) or resolved == self.root
        except (ValueError, RuntimeError, OSError):
            return False

    def walk(self) -> Generator[Path, None, None]:
        """
        Walk the directory structure safely and yield eligible files for scanning.
        """
        # If the root itself is a single file, validate and yield directly
        if self.root.is_file():
            if is_safe_file_size(self.root, self.max_file_size) and not is_binary_file(self.root, trusted_root=self.root):
                yield self.root
            return

        if not self.root.is_dir():
            self.warnings.append(f"Target path does not exist or is not a directory: {self.root}")
            return

        visited_real_dirs: Set[str] = set()
        root_depth = len(self.root.parts)

        for dirpath_str, dirnames, filenames in os.walk(
            self.root,
            topdown=True,
            followlinks=self.follow_symlinks,
            onerror=self._on_walk_error,
        ):
            current_dir = Path(dirpath_str)
            try:
                resolved_dir = current_dir.resolve()
            except (OSError, RuntimeError) as e:
                self.warnings.append(f"Cannot resolve directory {current_dir}: {e}")
                dirnames.clear()
                continue

            # Security Check 1: Root Boundary Containment
            if not self.is_safe_target_path(resolved_dir):
                self.warnings.append(f"Skipping symlink directory escaping root: {current_dir}")
                dirnames.clear()
                continue

            # Security Check 2: Loop / Recursion Bomb Prevention
            real_key = str(resolved_dir)
            if real_key in visited_real_dirs:
                # Cycle detected
                dirnames.clear()
                continue
            visited_real_dirs.add(real_key)

            # Security Check 3: Depth Limit Ceiling
            current_depth = len(current_dir.parts) - root_depth
            if current_depth > self.max_depth:
                self.warnings.append(f"Exceeded max traversal depth ({self.max_depth}) at: {current_dir}")
                dirnames.clear()
                continue

            # Prune ignored directory names in-place
            dirnames[:] = [d for d in dirnames if d not in self.ignored_dirs and not d.startswith(".git")]

            # Process files in current directory
            for filename in filenames:
                if filename in self.ignored_files or filename.endswith(".ai_security_engineer.bak"):
                    continue

                file_path = current_dir / filename

                # Security Check 4: Symlink Escape check for files
                if file_path.is_symlink() and not self.follow_symlinks:
                    self.warnings.append(f"Symlink skipped (follow_symlinks=False): {file_path}")
                    continue

                if not self.is_safe_target_path(file_path):
                    self.warnings.append(f"Skipping symlink file escaping root: {file_path}")
                    continue

                # Security Check 5: Size Limit
                if not is_safe_file_size(file_path, self.max_file_size):
                    continue

                # Security Check 6: Binary Filter
                if is_binary_file(file_path, trusted_root=self.root):
                    continue

                yield file_path

    def _on_walk_error(self, error: OSError) -> None:
        """Handle filesystem read/stat errors gracefully without crashing."""
        self.warnings.append(f"Filesystem walk error: {error}")
