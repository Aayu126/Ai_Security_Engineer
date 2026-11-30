"""
Static Application Security Testing (SAST) coordinator for AI Security Engineer.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import List, Optional

from ai_security_engineer.config import AISecurityEngineerConfig
from ai_security_engineer.core.engine import RuleDefinition
from ai_security_engineer.core.models import Category, Confidence, Finding, Location, Severity
from ai_security_engineer.filesystem.secure_file import safe_read_text
from ai_security_engineer.scanners.base import BaseScanner
from ai_security_engineer.scanners.sast.generic_rules import GENERIC_RULES
from ai_security_engineer.scanners.sast.python_ast import PythonASTSecurityVisitor


class SASTScanner(BaseScanner):
    """
    Coordinates static code analysis using AST for Python and pattern matchers for configurations.
    """

    @property
    def name(self) -> str:
        return "SAST Scanner"

    @property
    def category(self) -> Category:
        return Category.SAST

    def get_rules(self) -> List[RuleDefinition]:
        return [
            RuleDefinition(
                rule_id="SAST-001",
                category=Category.SAST,
                severity=Severity.HIGH,
                title="Command Injection via subprocess shell=True",
                description="Executing commands with shell=True creates command injection risks.",
                cwe="CWE-78",
            ),
            RuleDefinition(
                rule_id="SAST-002",
                category=Category.SAST,
                severity=Severity.HIGH,
                title="Command Injection Risk via os.system/os.popen",
                description="Direct system shell execution without parameter isolation.",
                cwe="CWE-78",
            ),
            RuleDefinition(
                rule_id="SAST-003",
                category=Category.SAST,
                severity=Severity.CRITICAL,
                title="Arbitrary Code Execution via Insecure Deserialization (pickle)",
                description="Untrusted pickle deserialization leads to remote code execution.",
                cwe="CWE-502",
            ),
            RuleDefinition(
                rule_id="SAST-004",
                category=Category.SAST,
                severity=Severity.HIGH,
                title="Insecure YAML Deserialization via yaml.load",
                description="Unsafe YAML loading permits instantiation of arbitrary Python objects.",
                cwe="CWE-502",
            ),
            RuleDefinition(
                rule_id="SAST-005",
                category=Category.SAST,
                severity=Severity.HIGH,
                title="Dangerous Dynamic Code Execution via eval()/exec()",
                description="Evaluating arbitrary string code at runtime.",
                cwe="CWE-95",
            ),
            RuleDefinition(
                rule_id="SAST-006",
                category=Category.SAST,
                severity=Severity.MEDIUM,
                title="Weak Cryptographic Hash Function (MD5/SHA1)",
                description="Broken collision-resistant hash functions.",
                cwe="CWE-328",
            ),
            RuleDefinition(
                rule_id="SAST-007",
                category=Category.SAST,
                severity=Severity.MEDIUM,
                title="Debug Mode Enabled in Web Framework",
                description="Exposes interactive debug shells and sensitive traceback info.",
                cwe="CWE-489",
            ),
            RuleDefinition(
                rule_id="SAST-008",
                category=Category.SAST,
                severity=Severity.HIGH,
                title="Disabled SSL/TLS Certificate Verification",
                description="Disabling certificate checks allows Man-in-the-Middle traffic interception.",
                cwe="CWE-295",
            ),
            RuleDefinition(
                rule_id="SAST-009",
                category=Category.SAST,
                severity=Severity.HIGH,
                title="Missing API Rate Limiting on Sensitive Endpoint",
                description="Route handles sensitive or state-mutating requests without rate limiting.",
                cwe="CWE-770",
            ),
            RuleDefinition(
                rule_id="SAST-010",
                category=Category.SAST,
                severity=Severity.HIGH,
                title="Missing File Upload Size Limit",
                description="File upload handler does not enforce maximum payload/file size check.",
                cwe="CWE-400",
            ),
            RuleDefinition(
                rule_id="SAST-011",
                category=Category.SAST,
                severity=Severity.HIGH,
                title="Potential Broken Object Level Authorization (BOLA / IDOR)",
                description="Database record fetched using object ID without verifying ownership against session.",
                cwe="CWE-639",
            ),
            RuleDefinition(
                rule_id="SAST-012",
                category=Category.SAST,
                severity=Severity.MEDIUM,
                title="Verbose Error or Traceback Leakage in Response",
                description="Raw exception strings or stack traces leaked to callers in responses.",
                cwe="CWE-209",
            ),
            RuleDefinition(
                rule_id="SAST-013",
                category=Category.SAST,
                severity=Severity.MEDIUM,
                title="Insecure Session Cookie Flags",
                description="Cookies set without HttpOnly, Secure, or SameSite attributes.",
                cwe="CWE-1004",
            ),
            RuleDefinition(
                rule_id="SAST-014",
                category=Category.SAST,
                severity=Severity.CRITICAL,
                title="SQL Injection via Unparameterized Query Execution",
                description="Dynamic string formatting or interpolation in database execute() methods.",
                cwe="CWE-89",
            ),
            RuleDefinition(
                rule_id="SAST-015",
                category=Category.SAST,
                severity=Severity.HIGH,
                title="Path Traversal Risk in File Operation (Unsanitized User Path)",
                description="Filesystem operation with unvalidated dynamic path without canonical boundary containment.",
                cwe="CWE-22",
            ),
            RuleDefinition(
                rule_id="SAST-016",
                category=Category.SAST,
                severity=Severity.HIGH,
                title="Cross-Site Scripting (XSS) via Unsafe HTML / Template Rendering",
                description="Dynamic or unescaped HTML template rendering risking script execution.",
                cwe="CWE-79",
            ),
            RuleDefinition(
                rule_id="MISC-001",
                category=Category.MISCONFIG,
                severity=Severity.MEDIUM,
                title="Dockerfile Running Container as Root",
                description="Missing non-root USER instruction.",
                cwe="CWE-250",
            ),
            RuleDefinition(
                rule_id="MISC-002",
                category=Category.MISCONFIG,
                severity=Severity.LOW,
                title="Cleartext HTTP URL in Configuration",
                description="Unencrypted communication link.",
                cwe="CWE-319",
            ),
            RuleDefinition(
                rule_id="MISC-003",
                category=Category.MISCONFIG,
                severity=Severity.HIGH,
                title="Session Replay Tool Recording Sensitive Inputs (PII Leakage Risk)",
                description="Session replay scripts recorded without strict input/keystroke masking (DPDP risk).",
                cwe="CWE-359",
            ),
            RuleDefinition(
                rule_id="MISC-004",
                category=Category.MISCONFIG,
                severity=Severity.HIGH,
                title="Missing Minor Age Verification Gate in Registration Model",
                description="User registration model collects credentials without age or parental consent verification.",
                cwe="CWE-284",
            ),
            RuleDefinition(
                rule_id="MISC-005",
                category=Category.MISCONFIG,
                severity=Severity.HIGH,
                title="Insecure Wildcard CORS Configuration with Credentials Allowed",
                description="CORS allows wildcard origin alongside credentials.",
                cwe="CWE-942",
            ),
            RuleDefinition(
                rule_id="MISC-006",
                category=Category.MISCONFIG,
                severity=Severity.MEDIUM,
                title="Disabled or Missing Baseline Web Security Headers",
                description="Web framework configuration explicitly disables HSTS, nosniff, or anti-clickjacking protection.",
                cwe="CWE-693",
            ),
        ]

    def scan_file(self, file_path: Path, target_root: Path) -> List[Finding]:
        findings: List[Finding] = []

        try:
            rel_path = file_path.relative_to(target_root)
        except ValueError:
            rel_path = file_path

        rel_path_str = str(rel_path).replace("\\", "/")

        # 1. Python AST Scan
        if file_path.suffix.lower() == ".py":
            try:
                source_code = safe_read_text(file_path, trusted_root=target_root)
                source_lines = source_code.splitlines()
                tree = ast.parse(source_code, filename=str(file_path))
                visitor = PythonASTSecurityVisitor(file_path_str=rel_path_str, source_lines=source_lines)
                visitor.visit(tree)
                findings.extend(visitor.findings)
            except SyntaxError:
                # Malformed Python file; skip AST safely without failing the whole audit
                pass
            except (OSError, PermissionError):
                pass

        # 2. Dockerfile inspection
        if file_path.name.lower() == "dockerfile":
            try:
                content = safe_read_text(file_path, trusted_root=target_root)
                lines = content.splitlines()
                has_user = any(line.strip().upper().startswith("USER ") for line in lines)
                if not has_user and lines:
                    findings.append(
                        Finding(
                            rule_id="MISC-001",
                            title="Dockerfile Running Container as Root",
                            description="Dockerfile does not specify a non-root USER instruction. The container will run with root privileges.",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.MEDIUM,
                            category=Category.MISCONFIG,
                            location=Location(file_path=rel_path_str, line_start=1, snippet=lines[0] if lines else ""),
                            cwe="CWE-250",
                        )
                    )
            except (OSError, PermissionError):
                pass

        # 3. KAV-SEC-07: Generic Rules Inspection (MISC-002, MISC-003, MISC-005, MISC-006)
        # Scan code, template, and configuration files, excluding package manager lockfiles
        if file_path.name not in {"package-lock.json", "poetry.lock", "Cargo.lock"}:
            scannable_suffixes = {
                ".py", ".env", ".yaml", ".yml", ".json", ".toml", ".ini", ".conf", ".cfg",
                ".html", ".htm", ".js", ".jsx", ".ts", ".tsx",
            }
            if file_path.suffix.lower() in scannable_suffixes:
                try:
                    content = safe_read_text(file_path, trusted_root=target_root)
                    lines = content.splitlines()

                    # Line-by-line inspection
                    for line_idx, line in enumerate(lines, start=1):
                        stripped = line.strip()
                        if not stripped or stripped.startswith("#"):
                            continue
                        for rule in GENERIC_RULES:
                            if rule["rule_id"] in {"MISC-002", "MISC-003", "MISC-005", "MISC-006"}:
                                if rule["pattern"].search(line):
                                    findings.append(
                                        Finding(
                                            rule_id=rule["rule_id"],
                                            title=rule["title"],
                                            description=rule["description"],
                                            severity=rule["severity"],
                                            confidence=rule["confidence"],
                                            category=rule["category"],
                                            location=Location(
                                                file_path=rel_path_str,
                                                line_start=line_idx,
                                                snippet=stripped[:150],
                                            ),
                                            cwe=rule["cwe"],
                                        )
                                    )

                    # Multi-line check for CORS wildcard with credentials (MISC-005)
                    if not any(f.rule_id == "MISC-005" for f in findings):
                        cors_rule = next((r for r in GENERIC_RULES if r["rule_id"] == "MISC-005"), None)
                        if cors_rule and cors_rule["pattern"].search(content):
                            findings.append(
                                Finding(
                                    rule_id="MISC-005",
                                    title=cors_rule["title"],
                                    description=cors_rule["description"],
                                    severity=cors_rule["severity"],
                                    confidence=cors_rule["confidence"],
                                    category=cors_rule["category"],
                                    location=Location(
                                        file_path=rel_path_str,
                                        line_start=1,
                                        snippet="CORS wildcard configuration paired with allow_credentials=True",
                                    ),
                                    cwe=cors_rule["cwe"],
                                )
                            )
                except (OSError, PermissionError):
                    pass

        return findings
