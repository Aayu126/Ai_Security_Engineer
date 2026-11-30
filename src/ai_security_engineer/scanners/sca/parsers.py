"""
Static parsers for dependency manifests and lockfiles.
Pure static analysis: does not execute package managers or build scripts.
Supports:
- Python: requirements.txt (and variants), pyproject.toml, Pipfile, Pipfile.lock, poetry.lock
- JavaScript/Node.js: package.json, package-lock.json (v1, v2, v3), yarn.lock (v1 & v2+), pnpm-lock.yaml
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set, Tuple
import tomllib
import yaml

from ai_security_engineer.filesystem.secure_file import safe_open, safe_read_text


@dataclass
class ParsedDependency:
    """Discovered package dependency."""
    name: str
    version: str
    ecosystem: str
    file_path: str
    line_number: int
    is_direct: bool = True
    raw_spec: str = ""
    environment_marker: str = ""


class ManifestParseError(Exception):
    """Exception raised when a supported dependency manifest fails to parse due to invalid syntax."""
    def __init__(self, file_path: str, reason: str, line_no: int = 1):
        super().__init__(f"Failed to parse manifest '{file_path}': {reason}")
        self.file_path = file_path
        self.reason = reason
        self.line_no = line_no


def _find_dependency_line(lines: List[str], search_terms: List[str], fallback: int = 1) -> int:
    """Find line number in file matching search terms."""
    for idx, line in enumerate(lines, start=1):
        if any(term in line for term in search_terms):
            return idx
    return fallback


def normalize_version_specifier(ver_str: str, ecosystem: str = "PyPI") -> str:
    """Normalize npm/pypi version ranges to valid SpecifierSet strings."""
    s = ver_str.strip()
    if not s or s in {"*", "latest", "x", "X"}:
        return "*"

    if s.startswith("v") and len(s) > 1 and s[1].isdigit():
        s = s[1:]
    if s.startswith("="):
        s = s.lstrip("=")

    # Handle npm wildcard X.Y.x or X.Y.*
    if re.match(r"^\d+\.\d+\.[xX\*]$", s):
        parts = s.split(".")
        major, minor = int(parts[0]), int(parts[1])
        return f">={major}.{minor}.0,<{major}.{minor + 1}.0"

    # Handle npm wildcard X.x or X.*
    if re.match(r"^\d+\.[xX\*]$", s):
        major = int(s.split(".")[0])
        return f">={major}.0.0,<{major + 1}.0.0"

    # Handle npm caret syntax: ^X.Y.Z
    if s.startswith("^"):
        v_part = s[1:].strip()
        parts = re.findall(r"\d+", v_part)
        if parts:
            major = int(parts[0])
            minor = int(parts[1]) if len(parts) > 1 else 0
            patch = int(parts[2]) if len(parts) > 2 else 0
            if major > 0:
                return f">={major}.{minor}.{patch},<{major + 1}.0.0"
            elif minor > 0:
                return f">=0.{minor}.{patch},<0.{minor + 1}.0"
            else:
                return f"==0.0.{patch}"

    # Handle npm tilde syntax: ~X.Y.Z
    if s.startswith("~"):
        v_part = s[1:].strip()
        parts = re.findall(r"\d+", v_part)
        if parts:
            major = int(parts[0])
            minor = int(parts[1]) if len(parts) > 1 else 0
            patch = int(parts[2]) if len(parts) > 2 else 0
            return f">={major}.{minor}.{patch},<{major}.{minor + 1}.0"

    # Handle npm space-separated multiple bounds: '>=1.0.0 <1.7.4'
    if " " in s and any(op in s for op in [">", "<", "="]):
        parts = [p.strip() for p in s.split() if p.strip()]
        return ",".join(parts)

    return s


class LockfileParser:
    """
    Safely parses dependency files without invoking external tools.
    """

    REQUIREMENTS_PATTERN = re.compile(r"^([a-zA-Z0-9_\-\.]+)\s*([=><!~]+.*)$")

    @classmethod
    def parse_requirements_txt(
        cls,
        file_path: Path,
        rel_path_str: str,
        visited_paths: Optional[Set[Path]] = None,
        target_root: Optional[Path] = None,
    ) -> List[ParsedDependency]:
        """Parse pip requirements.txt and its variants, safely traversing local relative includes."""
        if visited_paths is None:
            visited_paths = set()
        visited_paths.add(file_path.resolve())

        deps: List[ParsedDependency] = []
        try:
            with safe_open(file_path, "r", trusted_root=target_root, encoding="utf-8", errors="replace") as f:
                for line_idx, line in enumerate(f, start=1):
                    clean = line.strip()
                    if not clean or clean.startswith("#"):
                        continue

                    # Handle relative includes (-r or --requirement)
                    if clean.startswith(("-r", "--requirement")):
                        parts = re.split(r"\s+", clean, maxsplit=1)
                        if len(parts) > 1:
                            inc_filename = parts[1].strip()
                            inc_path = (file_path.parent / inc_filename).resolve()
                            if inc_path.exists() and inc_path.is_file() and inc_path not in visited_paths:
                                if target_root is not None:
                                    root_canon = target_root.resolve()
                                    if not inc_path.is_relative_to(root_canon) and inc_path != root_canon:
                                        continue
                                try:
                                    inc_rel = str(inc_path.relative_to(file_path.parent)).replace("\\", "/")
                                except ValueError:
                                    inc_rel = str(inc_path).replace("\\", "/")
                                deps.extend(cls.parse_requirements_txt(inc_path, inc_rel, visited_paths, target_root=target_root))
                        continue

                    if clean.startswith(("-", "--")):
                        continue

                    # Remove inline comments
                    clean = clean.split("#", 1)[0].strip()

                    # Strip inline hashes
                    clean = re.sub(r"--hash=\S+", "", clean).strip()

                    # Handle environment markers (e.g. requests==2.28.1; python_version >= '3.8')
                    env_marker = ""
                    spec_part = clean
                    if ";" in clean:
                        spec_part, env_marker = clean.split(";", 1)
                        spec_part = spec_part.strip()
                        env_marker = env_marker.strip()

                    if not spec_part:
                        continue

                    match = cls.REQUIREMENTS_PATTERN.match(spec_part)
                    if match:
                        pkg_name = match.group(1).lower().replace("_", "-")
                        ver_spec = match.group(2).strip()
                        if ver_spec.startswith("=="):
                            version_val = ver_spec.lstrip("=").strip()
                        else:
                            version_val = ver_spec

                        deps.append(
                            ParsedDependency(
                                name=pkg_name,
                                version=version_val,
                                ecosystem="PyPI",
                                file_path=rel_path_str,
                                line_number=line_idx,
                                raw_spec=clean,
                                environment_marker=env_marker,
                                is_direct=True,
                            )
                        )
                    else:
                        # Unpinned package or Git URL
                        pkg_name = re.split(r"[;<=>]", spec_part)[0].strip().lower().replace("_", "-")
                        if pkg_name and not pkg_name.startswith(("git+", "http://", "https://")):
                            deps.append(
                                ParsedDependency(
                                    name=pkg_name,
                                    version="*",
                                    ecosystem="PyPI",
                                    file_path=rel_path_str,
                                    line_number=line_idx,
                                    raw_spec=clean,
                                    environment_marker=env_marker,
                                    is_direct=True,
                                )
                            )
        except (OSError, PermissionError):
            pass
        return deps

    @classmethod
    def parse_pyproject_toml(cls, file_path: Path, rel_path_str: str, target_root: Optional[Path] = None) -> List[ParsedDependency]:
        """Parse PEP 621 and Poetry dependencies from pyproject.toml."""
        deps: List[ParsedDependency] = []
        try:
            content = safe_read_text(file_path, trusted_root=target_root)
            if not content.strip():
                return deps
            lines = content.splitlines()
            try:
                data = tomllib.loads(content)
            except tomllib.TOMLDecodeError as err:
                raise ManifestParseError(rel_path_str, f"Invalid TOML: {err}")

            # 1. PEP 621 [project.dependencies]
            project = data.get("project", {})
            if isinstance(project, dict):
                raw_deps = project.get("dependencies", [])
                if isinstance(raw_deps, list):
                    for dep_str in raw_deps:
                        if isinstance(dep_str, str):
                            clean = dep_str.strip()
                            env_marker = ""
                            if ";" in clean:
                                clean, env_marker = clean.split(";", 1)
                                clean = clean.strip()
                                env_marker = env_marker.strip()
                            m = cls.REQUIREMENTS_PATTERN.match(clean)
                            if m:
                                pkg = m.group(1).lower().replace("_", "-")
                                spec = m.group(2).strip()
                                ver = spec.lstrip("=").strip() if spec.startswith("==") else spec
                            else:
                                pkg = re.split(r"[;<=>]", clean)[0].strip().lower().replace("_", "-")
                                ver = "*"
                            if pkg:
                                line_no = _find_dependency_line(lines, [f'"{pkg}', f"'{pkg}"])
                                deps.append(
                                    ParsedDependency(
                                        name=pkg,
                                        version=normalize_version_specifier(ver, "PyPI"),
                                        ecosystem="PyPI",
                                        file_path=rel_path_str,
                                        line_number=line_no,
                                        raw_spec=dep_str,
                                        environment_marker=env_marker,
                                        is_direct=True,
                                    )
                                )

                # PEP 621 [project.optional-dependencies]
                opt_deps = project.get("optional-dependencies", {})
                if isinstance(opt_deps, dict):
                    for group_name, group_list in opt_deps.items():
                        if isinstance(group_list, list):
                            for dep_str in group_list:
                                if isinstance(dep_str, str):
                                    clean = dep_str.strip()
                                    env_marker = ""
                                    if ";" in clean:
                                        clean, env_marker = clean.split(";", 1)
                                        clean = clean.strip()
                                        env_marker = env_marker.strip()
                                    m = cls.REQUIREMENTS_PATTERN.match(clean)
                                    if m:
                                        pkg = m.group(1).lower().replace("_", "-")
                                        spec = m.group(2).strip()
                                        ver = spec.lstrip("=").strip() if spec.startswith("==") else spec
                                    else:
                                        pkg = re.split(r"[;<=>]", clean)[0].strip().lower().replace("_", "-")
                                        ver = "*"
                                    if pkg:
                                        line_no = _find_dependency_line(lines, [f'"{pkg}', f"'{pkg}"])
                                        deps.append(
                                            ParsedDependency(
                                                name=pkg,
                                                version=normalize_version_specifier(ver, "PyPI"),
                                                ecosystem="PyPI",
                                                file_path=rel_path_str,
                                                line_number=line_no,
                                                raw_spec=dep_str,
                                                environment_marker=env_marker,
                                                is_direct=True,
                                            )
                                        )

            # 2. Poetry [tool.poetry.dependencies]
            poetry = data.get("tool", {}).get("poetry", {})
            if isinstance(poetry, dict):
                poetry_deps = poetry.get("dependencies", {})
                if isinstance(poetry_deps, dict):
                    for pkg, ver_info in poetry_deps.items():
                        if pkg.lower() == "python":
                            continue
                        if isinstance(ver_info, str):
                            ver_str = ver_info
                        elif isinstance(ver_info, dict):
                            ver_str = ver_info.get("version", "*")
                        else:
                            ver_str = "*"
                        pkg_clean = pkg.lower().replace("_", "-")
                        line_no = _find_dependency_line(lines, [f"{pkg} =", f'"{pkg}"', f"'{pkg}'"])
                        deps.append(
                            ParsedDependency(
                                name=pkg_clean,
                                version=normalize_version_specifier(ver_str, "PyPI"),
                                ecosystem="PyPI",
                                file_path=rel_path_str,
                                line_number=line_no,
                                raw_spec=str(ver_info),
                                is_direct=True,
                            )
                        )
        except (OSError, PermissionError):
            pass
        return deps

    @classmethod
    def parse_pipfile(cls, file_path: Path, rel_path_str: str, target_root: Optional[Path] = None) -> List[ParsedDependency]:
        """Parse Pipfile dependencies."""
        deps: List[ParsedDependency] = []
        try:
            content = safe_read_text(file_path, trusted_root=target_root)
            if not content.strip():
                return deps
            lines = content.splitlines()
            try:
                data = tomllib.loads(content)
            except tomllib.TOMLDecodeError as err:
                raise ManifestParseError(rel_path_str, f"Invalid TOML: {err}")

            sections = ["packages", "dev-packages"]
            for sec in sections:
                pkgs = data.get(sec, {})
                if isinstance(pkgs, dict):
                    for pkg, val in pkgs.items():
                        if isinstance(val, str):
                            ver_str = val.lstrip("=").strip() if val.startswith("==") else val
                        elif isinstance(val, dict):
                            raw_v = val.get("version", "*")
                            ver_str = raw_v.lstrip("=").strip() if raw_v.startswith("==") else raw_v
                        else:
                            ver_str = "*"
                        pkg_clean = pkg.lower().replace("_", "-")
                        line_no = _find_dependency_line(lines, [f"{pkg} =", f'"{pkg}"', f"'{pkg}'"])
                        deps.append(
                            ParsedDependency(
                                name=pkg_clean,
                                version=normalize_version_specifier(ver_str, "PyPI"),
                                ecosystem="PyPI",
                                file_path=rel_path_str,
                                line_number=line_no,
                                is_direct=True,
                            )
                        )
        except (OSError, PermissionError):
            pass
        return deps

    @classmethod
    def parse_pipfile_lock(cls, file_path: Path, rel_path_str: str, target_root: Optional[Path] = None) -> List[ParsedDependency]:
        """Parse Pipfile.lock pinned dependencies."""
        deps: List[ParsedDependency] = []
        try:
            content = safe_read_text(file_path, trusted_root=target_root)
            if not content.strip():
                return deps
            lines = content.splitlines()
            try:
                data = json.loads(content)
            except json.JSONDecodeError as err:
                raise ManifestParseError(rel_path_str, f"Invalid JSON on line {err.lineno}: {err.msg}", line_no=err.lineno)

            sections = ["default", "develop"]
            for sec in sections:
                pkgs = data.get(sec, {})
                if isinstance(pkgs, dict):
                    for pkg, info in pkgs.items():
                        if isinstance(info, dict):
                            raw_ver = info.get("version", "")
                            ver = raw_ver.lstrip("=").strip()
                            if ver:
                                pkg_clean = pkg.lower().replace("_", "-")
                                line_no = _find_dependency_line(lines, [f'"{pkg}":'])
                                deps.append(
                                    ParsedDependency(
                                        name=pkg_clean,
                                        version=ver,
                                        ecosystem="PyPI",
                                        file_path=rel_path_str,
                                        line_number=line_no,
                                        is_direct=(sec == "default"),
                                    )
                                )
        except (OSError, PermissionError):
            pass
        return deps

    @classmethod
    def parse_poetry_lock(cls, file_path: Path, rel_path_str: str, target_root: Optional[Path] = None) -> List[ParsedDependency]:
        """Parse poetry.lock locked packages."""
        deps: List[ParsedDependency] = []
        try:
            content = safe_read_text(file_path, trusted_root=target_root)
            if not content.strip():
                return deps
            lines = content.splitlines()
            try:
                data = tomllib.loads(content)
            except tomllib.TOMLDecodeError as err:
                raise ManifestParseError(rel_path_str, f"Invalid TOML: {err}")

            packages = data.get("package", [])
            if isinstance(packages, list):
                for pkg_info in packages:
                    if isinstance(pkg_info, dict):
                        name = pkg_info.get("name", "")
                        version = pkg_info.get("version", "")
                        if name and version:
                            pkg_clean = name.lower().replace("_", "-")
                            line_no = _find_dependency_line(lines, [f'name = "{name}"', f"name = '{name}'"])
                            deps.append(
                                ParsedDependency(
                                    name=pkg_clean,
                                    version=version,
                                    ecosystem="PyPI",
                                    file_path=rel_path_str,
                                    line_number=line_no,
                                    is_direct=False,
                                )
                            )
        except (OSError, PermissionError):
            pass
        return deps

    @classmethod
    def parse_package_json(cls, file_path: Path, rel_path_str: str, target_root: Optional[Path] = None) -> List[ParsedDependency]:
        """Parse Node.js package.json direct dependencies."""
        deps: List[ParsedDependency] = []
        try:
            content = safe_read_text(file_path, trusted_root=target_root)
            if not content.strip():
                return deps
            lines = content.splitlines()
            try:
                data = json.loads(content)
            except json.JSONDecodeError as err:
                raise ManifestParseError(rel_path_str, f"Invalid JSON on line {err.lineno}: {err.msg}", line_no=err.lineno)

            sections = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]
            for sec in sections:
                pkgs = data.get(sec, {})
                if isinstance(pkgs, dict):
                    for pkg, ver_spec in pkgs.items():
                        if isinstance(ver_spec, str):
                            line_no = _find_dependency_line(lines, [f'"{pkg}":'])
                            norm_ver = normalize_version_specifier(ver_spec, "npm")
                            deps.append(
                                ParsedDependency(
                                    name=pkg.lower(),
                                    version=norm_ver,
                                    ecosystem="npm",
                                    file_path=rel_path_str,
                                    line_number=line_no,
                                    raw_spec=ver_spec,
                                    is_direct=True,
                                )
                            )
        except (OSError, PermissionError):
            pass
        return deps

    @classmethod
    def parse_package_lock_json(cls, file_path: Path, rel_path_str: str, target_root: Optional[Path] = None) -> List[ParsedDependency]:
        """Parse npm package-lock.json (v1, v2, v3)."""
        deps: List[ParsedDependency] = []
        try:
            content = safe_read_text(file_path, trusted_root=target_root)
            if not content.strip():
                return deps
            lines = content.splitlines()
            try:
                data = json.loads(content)
            except json.JSONDecodeError as err:
                raise ManifestParseError(rel_path_str, f"Invalid JSON on line {err.lineno}: {err.msg}", line_no=err.lineno)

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
                            line_no = _find_dependency_line(lines, [f'"{name}":', f'"version": "{version}"'])
                            is_direct = not (pkg_path.count("node_modules/") > 1)
                            deps.append(
                                ParsedDependency(
                                    name=name.lower(),
                                    version=version,
                                    ecosystem="npm",
                                    file_path=rel_path_str,
                                    line_number=line_no,
                                    is_direct=is_direct,
                                )
                            )

            # npm lockfile v1 fallback
            dependencies = data.get("dependencies", {})
            if isinstance(dependencies, dict) and not deps:
                for name, info in dependencies.items():
                    if isinstance(info, dict):
                        version = info.get("version", "")
                        if version:
                            line_no = _find_dependency_line(lines, [f'"{name}":', f'"version": "{version}"'])
                            deps.append(
                                ParsedDependency(
                                    name=name.lower(),
                                    version=version,
                                    ecosystem="npm",
                                    file_path=rel_path_str,
                                    line_number=line_no,
                                    is_direct=False,
                                )
                            )
        except (OSError, PermissionError):
            pass
        return deps

    @classmethod
    def parse_yarn_lock(cls, file_path: Path, rel_path_str: str, target_root: Optional[Path] = None) -> List[ParsedDependency]:
        """Parse Yarn lockfile (v1 text format or v2+ YAML format)."""
        deps: List[ParsedDependency] = []
        try:
            content = safe_read_text(file_path, trusted_root=target_root)
            if not content.strip():
                return deps
            lines = content.splitlines()

            # Attempt YAML parsing for Yarn v2+ Berry
            if "__metadata:" in content:
                try:
                    data = yaml.safe_load(content)
                except yaml.YAMLError as err:
                    raise ManifestParseError(rel_path_str, f"Invalid YAML: {err}")

                if isinstance(data, dict):
                    for key, info in data.items():
                        if key == "__metadata" or not isinstance(info, dict):
                            continue
                        version = info.get("version", "")
                        m = re.match(r'^"?(@?[^@\s:]+)', key)
                        if m and version:
                            pkg_name = m.group(1).lower()
                            line_no = _find_dependency_line(lines, [f'"{key}"', f"{key}:", f'"{m.group(1)}@', f"{m.group(1)}:"])
                            deps.append(
                                ParsedDependency(
                                    name=pkg_name,
                                    version=version,
                                    ecosystem="npm",
                                    file_path=rel_path_str,
                                    line_number=line_no,
                                    is_direct=False,
                                )
                            )
                    return deps

            # Yarn v1 text parser
            current_pkg: Optional[str] = None
            current_line: int = 1
            for line_idx, line in enumerate(lines, start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue

                # Header entry: e.g. "axios@^1.7.0", axios@1.7.2:
                if not line.startswith(" ") and not line.startswith("\t"):
                    m = re.match(r'^"?(@?[^@\s:]+)@.*:\s*$', stripped)
                    if m:
                        current_pkg = m.group(1)
                        current_line = line_idx
                    else:
                        current_pkg = None
                elif current_pkg and "version" in stripped:
                    vm = re.search(r'version\s+"?([^"\s]+)"?', stripped)
                    if vm:
                        version = vm.group(1)
                        deps.append(
                            ParsedDependency(
                                name=current_pkg.lower(),
                                version=version,
                                ecosystem="npm",
                                file_path=rel_path_str,
                                line_number=current_line,
                                is_direct=False,
                            )
                        )
                        current_pkg = None
        except (OSError, PermissionError):
            pass
        return deps

    @classmethod
    def parse_pnpm_lock_yaml(cls, file_path: Path, rel_path_str: str, target_root: Optional[Path] = None) -> List[ParsedDependency]:
        """Parse pnpm lockfile (pnpm-lock.yaml)."""
        deps: List[ParsedDependency] = []
        try:
            content = safe_read_text(file_path, trusted_root=target_root)
            if not content.strip():
                return deps
            lines = content.splitlines()
            try:
                data = yaml.safe_load(content)
            except yaml.YAMLError as err:
                raise ManifestParseError(rel_path_str, f"Invalid YAML: {err}")

            if not isinstance(data, dict):
                return deps

            packages = data.get("packages", {})
            if isinstance(packages, dict):
                for pkg_key in packages.keys():
                    # pnpm keys: '/axios@1.7.2', '/axios/1.7.2', 'axios@1.7.2', '/@scope/pkg@1.2.3'
                    m = re.match(r"^/?(@?[^@/]+(?:/[^@/]+)?)[@/]([^_()]+)", pkg_key)
                    if m:
                        pkg_name = m.group(1)
                        pkg_version = m.group(2)
                        line_no = _find_dependency_line(lines, [f"'{pkg_key}':", f'"{pkg_key}":', f"{pkg_key}:", f"{pkg_name}@"])
                        deps.append(
                            ParsedDependency(
                                name=pkg_name.lower(),
                                version=pkg_version,
                                ecosystem="npm",
                                file_path=rel_path_str,
                                line_number=line_no,
                                is_direct=False,
                            )
                        )
        except (OSError, PermissionError):
            pass
        return deps
