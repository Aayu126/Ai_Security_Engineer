"""
Software Composition Analysis (SCA) dependency scanner for AI Security Engineer.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Set, Tuple

from ai_security_engineer.config import AISecurityEngineerConfig
from ai_security_engineer.core.engine import RuleDefinition
from ai_security_engineer.core.models import (
    Category,
    Confidence,
    Finding,
    Location,
    RemediationRecipe,
    Severity,
)
from ai_security_engineer.scanners.base import BaseScanner
from ai_security_engineer.scanners.sca.advisory_db import OFFLINE_ADVISORIES, AdvisoryDatabase
from ai_security_engineer.scanners.sca.parsers import LockfileParser, ManifestParseError, ParsedDependency


class SCAScanner(BaseScanner):
    """
    Scans project dependency manifests statically against local advisory databases.
    """

    @property
    def name(self) -> str:
        return "SCA Dependency Scanner"

    @property
    def category(self) -> Category:
        return Category.SCA

    def get_rules(self) -> List[RuleDefinition]:
        rules = [
            RuleDefinition(
                rule_id=f"SCA-{adv.cve}",
                category=Category.SCA,
                severity=adv.severity,
                title=f"{adv.package}: {adv.title}",
                description=adv.description,
                cwe="CWE-1395",
            )
            for adv in OFFLINE_ADVISORIES
        ]
        rules.append(
            RuleDefinition(
                rule_id="SCA-UNSUPPORTED-MANIFEST",
                category=Category.SCA,
                severity=Severity.INFO,
                title="Unsupported Dependency Manifest Format",
                description="Detected dependency manifest format not yet supported by static SCA parser.",
                cwe="CWE-1395",
            )
        )
        return rules

    def scan_file(self, file_path: Path, target_root: Path) -> List[Finding]:
        findings: List[Finding] = []

        try:
            rel_path = file_path.relative_to(target_root)
        except ValueError:
            rel_path = file_path

        rel_path_str = str(rel_path).replace("\\", "/")
        name = file_path.name.lower()

        # Report unsupported manifests rather than silently ignoring them
        UNSUPPORTED_MANIFESTS = {
            "cargo.lock": "Cargo (Rust)",
            "go.mod": "Go Modules (Go)",
            "pom.xml": "Maven (Java)",
            "build.gradle": "Gradle (Java)",
            "gemfile.lock": "Bundler (Ruby)",
            "composer.lock": "Composer (PHP)",
        }
        if name in UNSUPPORTED_MANIFESTS:
            ecosystem_desc = UNSUPPORTED_MANIFESTS[name]
            findings.append(
                Finding(
                    rule_id="SCA-UNSUPPORTED-MANIFEST",
                    title=f"Unsupported Dependency Manifest: {file_path.name}",
                    description=(
                        f"Dependency manifest '{file_path.name}' ({ecosystem_desc}) was detected, but static parsing "
                        f"for this ecosystem is not yet implemented in AI Security Engineer v0.1.0. "
                        f"Supported formats: requirements.txt (pip), pyproject.toml, Pipfile / Pipfile.lock, poetry.lock, "
                        f"package.json, package-lock.json v2/v3, yarn.lock, and pnpm-lock.yaml. "
                        f"Dependencies in this file were not evaluated."
                    ),
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    category=Category.SCA,
                    location=Location(
                        file_path=rel_path_str,
                        line_start=1,
                        snippet=f"Detected: {file_path.name}",
                    ),
                    cwe="CWE-1395",
                )
            )
            return findings

        parsed_deps: List[ParsedDependency] = []
        try:
            if name == "requirements.txt" or (name.endswith(".txt") and "requirement" in name):
                parsed_deps = LockfileParser.parse_requirements_txt(file_path, rel_path_str, target_root=target_root)
            elif name == "pyproject.toml":
                parsed_deps = LockfileParser.parse_pyproject_toml(file_path, rel_path_str, target_root=target_root)
            elif name == "pipfile":
                parsed_deps = LockfileParser.parse_pipfile(file_path, rel_path_str, target_root=target_root)
            elif name == "pipfile.lock":
                parsed_deps = LockfileParser.parse_pipfile_lock(file_path, rel_path_str, target_root=target_root)
            elif name == "poetry.lock":
                parsed_deps = LockfileParser.parse_poetry_lock(file_path, rel_path_str, target_root=target_root)
            elif name == "package.json":
                parsed_deps = LockfileParser.parse_package_json(file_path, rel_path_str, target_root=target_root)
            elif name == "package-lock.json":
                parsed_deps = LockfileParser.parse_package_lock_json(file_path, rel_path_str, target_root=target_root)
            elif name == "yarn.lock":
                parsed_deps = LockfileParser.parse_yarn_lock(file_path, rel_path_str, target_root=target_root)
            elif name == "pnpm-lock.yaml":
                parsed_deps = LockfileParser.parse_pnpm_lock_yaml(file_path, rel_path_str, target_root=target_root)
        except ManifestParseError as e:
            findings.append(
                Finding(
                    rule_id="SCA-UNSUPPORTED-MANIFEST",
                    title=f"Malformed Dependency Manifest: {file_path.name}",
                    description=(
                        f"Failed to parse dependency manifest '{file_path.name}' due to syntax error: {e.reason}. "
                        f"Dependencies in this file could not be audited."
                    ),
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    category=Category.SCA,
                    location=Location(
                        file_path=rel_path_str,
                        line_start=e.line_no or 1,
                        snippet=f"Malformed syntax in {file_path.name}: {e.reason}",
                    ),
                    cwe="CWE-1395",
                )
            )
            return findings

        seen_matches: Set[Tuple[str, str, str, int]] = set()

        for dep in parsed_deps:
            matches = AdvisoryDatabase.check_dependency(
                package=dep.name,
                version_str=dep.version,
                ecosystem=dep.ecosystem,
            )
            dep_type = "[Direct]" if dep.is_direct else "[Transitive]"
            cond_desc = f"\nCondition: {dep.environment_marker}" if dep.environment_marker else ""
            cond_snippet = f" (conditional: {dep.environment_marker})" if dep.environment_marker else ""

            for m in matches:
                dedup_key = (m.advisory.cve, dep.name, dep.version, dep.line_number)
                if dedup_key in seen_matches:
                    continue
                seen_matches.add(dedup_key)

                findings.append(
                    Finding(
                        rule_id=f"SCA-{m.advisory.cve}",
                        title=f"{dep_type} {m.title}",
                        description=f"{dep_type} {m.description}{cond_desc}",
                        severity=m.severity,
                        confidence=m.confidence,
                        category=Category.SCA,
                        location=Location(
                            file_path=rel_path_str,
                            line_start=dep.line_number,
                            snippet=f"{dep_type} {dep.name} {dep.version}{cond_snippet}",
                        ),
                        cwe="CWE-1395",
                        remediation=RemediationRecipe(
                            recipe_id=f"RECIPE-UPGRADE-{dep.name.upper()}",
                            title=f"Upgrade {dep.name} to >= {m.patched_version}",
                            description=f"Upgrade package '{dep.name}' to safe version '{m.patched_version}' or newer.",
                            target_line_start=dep.line_number,
                            can_auto_fix=False,
                        ),
                    )
                )

        return findings
