"""
Static parsers for dependency lockfiles (requirements.txt, package-lock.json).
Pure static analysis: does not execute package managers or build scripts.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Dict, List, Optional


@dataclass
class ParsedDependency:
    """Discovered package dependency."""
    name: str
    version: str
    ecosystem: str
    file_path: str
    line_number: int


class LockfileParser:
    """
    Safely parses dependency files without invoking external tools.
    """

    REQUIREMENTS_PATTERN = re.compile(r"^([a-zA-Z0-9_\-\.]+)\s*([=><!~]+)\s*([a-zA-Z0-9_\-\.]+)")

    @classmethod
    def parse_requirements_txt(cls, file_path: Path, rel_path_str: str) -> List[ParsedDependency]:
        deps: List[ParsedDependency] = []
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                for line_idx, line in enumerate(f, start=1):
                    clean = line.strip()
                    if not clean or clean.startswith(("#", "-", "--")):
                        continue

                    # Remove inline comments
                    clean = clean.split("#", 1)[0].strip()

                    match = cls.REQUIREMENTS_PATTERN.match(clean)
                    if match:
                        pkg_name = match.group(1).lower().replace("_", "-")
                        op = match.group(2)
                        version = match.group(3)
                        # We capture exact or pinned versions
                        deps.append(
                            ParsedDependency(
                                name=pkg_name,
                                version=version if op == "==" else f"{op}{version}",
                                ecosystem="PyPI",
                                file_path=rel_path_str,
                                line_number=line_idx,
                            )
                        )
                    else:
                        # Unpinned package name
                        pkg_name = re.split(r"[;<=>]", clean)[0].strip().lower().replace("_", "-")
                        if pkg_name:
                            deps.append(
                                ParsedDependency(
                                    name=pkg_name,
                                    version="*",
                                    ecosystem="PyPI",
                                    file_path=rel_path_str,
                                    line_number=line_idx,
                                )
                            )
        except (OSError, PermissionError):
            pass
        return deps

    @classmethod
    def parse_package_lock_json(cls, file_path: Path, rel_path_str: str) -> List[ParsedDependency]:
        deps: List[ParsedDependency] = []
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)

            if not isinstance(data, dict):
                return deps

            # npm lockfile v2 / v3
            packages = data.get("packages", {})
            if isinstance(packages, dict):
                for pkg_path, pkg_info in packages.items():
                    if not pkg_path:  # Root package
                        continue
                    if isinstance(pkg_info, dict):
                        version = pkg_info.get("version", "")
                        name = pkg_info.get("name", "")
                        if not name and pkg_path.startswith("node_modules/"):
                            name = pkg_path.split("node_modules/")[-1]
                        if name and version:
                            deps.append(
                                ParsedDependency(
                                    name=name.lower(),
                                    version=version,
                                    ecosystem="npm",
                                    file_path=rel_path_str,
                                    line_number=1,
                                )
                            )

            # npm lockfile v1 fallback
            dependencies = data.get("dependencies", {})
            if isinstance(dependencies, dict) and not deps:
                for name, info in dependencies.items():
                    if isinstance(info, dict):
                        version = info.get("version", "")
                        if version:
                            deps.append(
                                ParsedDependency(
                                    name=name.lower(),
                                    version=version,
                                    ecosystem="npm",
                                    file_path=rel_path_str,
                                    line_number=1,
                                )
                            )
        except (OSError, PermissionError, json.JSONDecodeError):
            pass
        return deps
