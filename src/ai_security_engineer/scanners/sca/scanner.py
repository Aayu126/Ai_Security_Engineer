"""
Software Composition Analysis (SCA) dependency scanner for AI Security Engineer.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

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
from ai_security_engineer.scanners.sca.parsers import LockfileParser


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
            "poetry.lock": "Poetry (Python)",
            "pipfile": "Pipenv (Python)",
            "pipfile.lock": "Pipenv (Python)",
            "yarn.lock": "Yarn (Node.js)",
            "pnpm-lock.yaml": "pnpm (Node.js)",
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
                        f"Supported formats: requirements.txt (pip) and package-lock.json v2/v3 (npm). "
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

        parsed_deps = []
        if name == "requirements.txt":
            parsed_deps = LockfileParser.parse_requirements_txt(file_path, rel_path_str)
        elif name == "package-lock.json":
            parsed_deps = LockfileParser.parse_package_lock_json(file_path, rel_path_str)

        for dep in parsed_deps:
            matches = AdvisoryDatabase.check_dependency(
                package=dep.name,
                version_str=dep.version,
                ecosystem=dep.ecosystem,
            )
            for m in matches:
                findings.append(
                    Finding(
                        rule_id=f"SCA-{m.advisory.cve}",
                        title=m.title,
                        description=m.description,
                        severity=m.severity,
                        confidence=m.confidence,
                        category=Category.SCA,
                        location=Location(
                            file_path=rel_path_str,
                            line_start=dep.line_number,
                            snippet=f"{dep.name} {dep.version}",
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
