"""
Pure Python AST security analyzer for detecting code execution, injection, and deserialization flaws.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from ai_security_engineer.core.models import (
    Category,
    Confidence,
    Finding,
    Location,
    RemediationRecipe,
    Severity,
)


class PythonASTSecurityVisitor(ast.NodeVisitor):
    """
    Traverses Python Abstract Syntax Trees looking for insecure API invocations.
    """

    def __init__(self, file_path_str: str, source_lines: List[str]) -> None:
        self.file_path_str = file_path_str
        self.source_lines = source_lines
        self.findings: List[Finding] = []

    def _get_snippet(self, node: ast.AST) -> str:
        line_idx = getattr(node, "lineno", 1) - 1
        if 0 <= line_idx < len(self.source_lines):
            return self.source_lines[line_idx].strip()
        return ""

    def visit_Call(self, node: ast.Call) -> None:
        # 1. SAST-001: Subprocess with shell=True (CWE-78)
        self._check_subprocess_shell_true(node)

        # 2. SAST-002: os.system / os.popen (CWE-78)
        self._check_os_system_popen(node)

        # 3. SAST-003: Insecure pickle deserialization (CWE-502)
        self._check_pickle(node)

        # 4. SAST-004: Insecure yaml.load (CWE-502)
        self._check_yaml_load(node)

        # 5. SAST-005: Dangerous eval / exec (CWE-95)
        self._check_eval_exec(node)

        # 6. SAST-006: Insecure cryptographic hash (CWE-328)
        self._check_weak_hash(node)

        # 7. SAST-007: Flask app.run(debug=True) (CWE-489)
        self._check_flask_debug(node)

        # 8. SAST-008: Disabled SSL verification (CWE-295)
        self._check_verify_false(node)

        self.generic_visit(node)

    def _check_subprocess_shell_true(self, node: ast.Call) -> None:
        func = node.func
        func_name = ""
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            if func.value.id == "subprocess":
                func_name = func.attr
        elif isinstance(func, ast.Name):
            func_name = func.id

        if func_name in {"Popen", "run", "call", "check_call", "check_output"}:
            for keyword in node.keywords:
                if keyword.arg == "shell":
                    if isinstance(keyword.value, ast.Constant) and keyword.value.value is True:
                        snippet = self._get_snippet(node)
                        self.findings.append(
                            Finding(
                                rule_id="SAST-001",
                                title="Command Injection via subprocess shell=True",
                                description=(
                                    f"Invocation of subprocess.{func_name} with shell=True enables "
                                    "command injection when untrusted input is passed."
                                ),
                                severity=Severity.HIGH,
                                confidence=Confidence.HIGH,
                                category=Category.SAST,
                                location=Location(
                                    file_path=self.file_path_str,
                                    line_start=node.lineno,
                                    snippet=snippet,
                                ),
                                cwe="CWE-78",
                                remediation=RemediationRecipe(
                                    recipe_id="RECIPE-SUBPROCESS-SHELL-FALSE",
                                    title="Set shell=False and pass arguments as a list",
                                    description="Change shell=True to shell=False and split commands into argument arrays.",
                                    target_line_start=node.lineno,
                                    can_auto_fix=True,
                                ),
                            )
                        )

    def _check_os_system_popen(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            if func.value.id == "os" and func.attr in {"system", "popen"}:
                snippet = self._get_snippet(node)
                self.findings.append(
                    Finding(
                        rule_id="SAST-002",
                        title=f"Command Injection Risk via os.{func.attr}",
                        description=f"Direct invocation of os.{func.attr} executes commands in a system shell without argument isolation.",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        category=Category.SAST,
                        location=Location(
                            file_path=self.file_path_str,
                            line_start=node.lineno,
                            snippet=snippet,
                        ),
                        cwe="CWE-78",
                        remediation=RemediationRecipe(
                            recipe_id="RECIPE-OS-SYSTEM-SUBPROCESS",
                            title="Replace os.system with subprocess.run",
                            description="Use subprocess.run(['cmd', 'arg'], shell=False, check=True).",
                            target_line_start=node.lineno,
                            can_auto_fix=False,
                        ),
                    )
                )

    def _check_pickle(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            if func.value.id == "pickle" and func.attr in {"loads", "load"}:
                snippet = self._get_snippet(node)
                self.findings.append(
                    Finding(
                        rule_id="SAST-003",
                        title="Arbitrary Code Execution via Insecure Deserialization (pickle)",
                        description="pickle deserialization allows arbitrary code execution if serialized data is untrusted.",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        category=Category.SAST,
                        location=Location(
                            file_path=self.file_path_str,
                            line_start=node.lineno,
                            snippet=snippet,
                        ),
                        cwe="CWE-502",
                        remediation=RemediationRecipe(
                            recipe_id="RECIPE-PICKLE-JSON",
                            title="Use safe serialization format (JSON/Protobuf)",
                            description="Replace pickle with json.loads() or a hardened schema validator.",
                            target_line_start=node.lineno,
                            can_auto_fix=False,
                        ),
                    )
                )

    def _check_yaml_load(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            if func.value.id == "yaml" and func.attr == "load":
                has_safe_loader = False
                for keyword in node.keywords:
                    if keyword.arg == "Loader":
                        # Check if Loader is yaml.SafeLoader
                        if isinstance(keyword.value, ast.Attribute) and keyword.value.attr == "SafeLoader":
                            has_safe_loader = True
                if not has_safe_loader:
                    snippet = self._get_snippet(node)
                    self.findings.append(
                        Finding(
                            rule_id="SAST-004",
                            title="Insecure YAML Deserialization via yaml.load",
                            description="yaml.load() without SafeLoader can deserialize arbitrary Python objects and execute code.",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            category=Category.SAST,
                            location=Location(
                                file_path=self.file_path_str,
                                line_start=node.lineno,
                                snippet=snippet,
                            ),
                            cwe="CWE-502",
                            remediation=RemediationRecipe(
                                recipe_id="RECIPE-YAML-SAFE-LOAD",
                                title="Replace yaml.load with yaml.safe_load",
                                description="Use yaml.safe_load(f) instead of yaml.load(f).",
                                target_line_start=node.lineno,
                                can_auto_fix=True,
                            ),
                        )
                    )

    def _check_eval_exec(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Name) and func.id in {"eval", "exec"}:
            snippet = self._get_snippet(node)
            self.findings.append(
                Finding(
                    rule_id="SAST-005",
                    title=f"Dangerous Dynamic Code Execution via {func.id}()",
                    description=f"{func.id}() executes arbitrary code strings at runtime, creating critical injection vulnerabilities.",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    category=Category.SAST,
                    location=Location(
                        file_path=self.file_path_str,
                        line_start=node.lineno,
                        snippet=snippet,
                    ),
                    cwe="CWE-95",
                    remediation=RemediationRecipe(
                        recipe_id="RECIPE-AST-LITERAL-EVAL",
                        title="Use ast.literal_eval for parsing data",
                        description="Replace eval() with ast.literal_eval() for safely evaluating Python literals.",
                        target_line_start=node.lineno,
                        can_auto_fix=False,
                    ),
                )
            )

    def _check_weak_hash(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            if func.value.id == "hashlib" and func.attr in {"md5", "sha1"}:
                # Check if used_for_security=False was passed
                for keyword in node.keywords:
                    if keyword.arg == "used_for_security" and isinstance(keyword.value, ast.Constant):
                        if keyword.value.value is False:
                            return  # Explicitly marked non-security use

                snippet = self._get_snippet(node)
                self.findings.append(
                    Finding(
                        rule_id="SAST-006",
                        title=f"Weak Cryptographic Hash Function hashlib.{func.attr}",
                        description=f"{func.attr.upper()} is vulnerable to collision attacks and must not be used for security-sensitive hashing.",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        category=Category.SAST,
                        location=Location(
                            file_path=self.file_path_str,
                            line_start=node.lineno,
                            snippet=snippet,
                        ),
                        cwe="CWE-328",
                        remediation=RemediationRecipe(
                            recipe_id="RECIPE-HASH-SHA256",
                            title="Upgrade to hashlib.sha256()",
                            description="Use hashlib.sha256() or SHA3 for cryptographic security.",
                            target_line_start=node.lineno,
                            can_auto_fix=True,
                        ),
                    )
                )

    def _check_flask_debug(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "run":
            for keyword in node.keywords:
                if keyword.arg == "debug" and isinstance(keyword.value, ast.Constant):
                    if keyword.value.value is True:
                        snippet = self._get_snippet(node)
                        self.findings.append(
                            Finding(
                                rule_id="SAST-007",
                                title="Debug Mode Enabled in Web Framework (app.run)",
                                description="Running a web framework with debug=True enables interactive debuggers with arbitrary code execution.",
                                severity=Severity.MEDIUM,
                                confidence=Confidence.HIGH,
                                category=Category.SAST,
                                location=Location(
                                    file_path=self.file_path_str,
                                    line_start=node.lineno,
                                    snippet=snippet,
                                ),
                                cwe="CWE-489",
                                remediation=RemediationRecipe(
                                    recipe_id="RECIPE-DEBUG-FALSE",
                                    title="Disable debug mode",
                                    description="Change debug=True to debug=False.",
                                    target_line_start=node.lineno,
                                    can_auto_fix=True,
                                ),
                            )
                        )

    def _check_verify_false(self, node: ast.Call) -> None:
        """
        Detect disabled SSL/TLS certificate verification in HTTP clients (KAV-SEC-11).
        Targets actual HTTP/network libraries (requests, httpx, urllib3, session, client)
        and avoids false positives on unrelated non-network functions.
        """
        has_verify_false = False
        for keyword in node.keywords:
            if keyword.arg in {"verify", "verify_ssl", "ssl_verify"} and isinstance(keyword.value, ast.Constant):
                if keyword.value.value is False:
                    has_verify_false = True
                    break

        if not has_verify_false:
            return

        # Distinguish network/HTTP client calls from unrelated non-network functions
        is_http_call = False
        confidence = Confidence.HIGH

        HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "send"}
        HTTP_CLASSES = {"Client", "AsyncClient", "Session", "HTTPAdapter", "PoolManager"}
        HTTP_RECEIVERS = {"requests", "httpx", "urllib3", "session", "client", "http", "api", "api_client", "downloader", "rest_client"}
        NON_HTTP_RECEIVERS = {
            "cache", "memcache", "redis", "db", "database", "store", "storage",
            "dict", "data", "map", "config", "settings", "signature", "auth",
            "token", "validator", "parser", "file", "os", "sys"
        }

        func = node.func
        if isinstance(func, ast.Attribute):
            attr_name = func.attr.lower()
            if isinstance(func.value, ast.Name):
                receiver_name = func.value.id.lower()
                if receiver_name in NON_HTTP_RECEIVERS:
                    return
                if receiver_name in HTTP_RECEIVERS:
                    is_http_call = True
                    confidence = Confidence.HIGH
                elif attr_name in HTTP_METHODS or func.attr in HTTP_CLASSES:
                    is_http_call = True
                    confidence = Confidence.MEDIUM
            elif attr_name in HTTP_METHODS or func.attr in HTTP_CLASSES:
                is_http_call = True
                confidence = Confidence.MEDIUM
        elif isinstance(func, ast.Name):
            func_name = func.id.lower()
            if func_name in {"request", "get", "post", "urlopen", "fetch", "send_request"}:
                is_http_call = True
                confidence = Confidence.MEDIUM

        if not is_http_call:
            # Unrelated function passing verify=False (e.g. data validation, signature check)
            return

        snippet = self._get_snippet(node)
        self.findings.append(
            Finding(
                rule_id="SAST-008",
                title="Disabled SSL/TLS Certificate Verification (verify=False)",
                description=(
                    "Disabling SSL/TLS certificate verification on network requests exposes traffic "
                    "to Man-in-the-Middle (MitM) interception and credential theft."
                ),
                severity=Severity.HIGH,
                confidence=confidence,
                category=Category.SAST,
                location=Location(
                    file_path=self.file_path_str,
                    line_start=node.lineno,
                    snippet=snippet,
                ),
                cwe="CWE-295",
                remediation=RemediationRecipe(
                    recipe_id="RECIPE-VERIFY-TRUE",
                    title="Enable SSL verification (verify=True)",
                    description="Remove verify=False or set verify=True to validate TLS certificates.",
                    target_line_start=node.lineno,
                    can_auto_fix=True,
                ),
            )
        )
