"""
Pure Python AST security analyzer for detecting code execution, injection, and deserialization flaws.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
import re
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

        # 9. SAST-013: Insecure Cookie Flags (CWE-1004)
        self._check_insecure_cookie(node)

        # 10. SAST-014: SQL Injection via unparameterized query execution (CWE-89)
        self._check_sql_injection(node)

        # 11. SAST-015: Path Traversal in File Operations (CWE-22)
        self._check_path_traversal(node)

        # 12. SAST-016: Cross-Site Scripting (XSS) via Unsafe HTML / Template (CWE-79)
        self._check_xss_template_injection(node)

        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_function_routes_and_security(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_function_routes_and_security(node)
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        self._check_verbose_error_leakage(node)
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._check_minor_consent_in_model(node)
        self.generic_visit(node)

    def _check_function_routes_and_security(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        # SAST-009: Missing Rate Limiting on API Route
        self._check_missing_rate_limiting(node)
        # SAST-010: Missing File Upload Size Limit
        self._check_unbounded_file_upload(node)
        # SAST-011: Broken Object Level Authorization (BOLA / IDOR)
        self._check_bola_idor(node)

    def _is_route_decorator(self, dec: ast.AST) -> tuple[bool, str, str]:
        """Returns (is_route, method_or_attr, route_path)."""
        if isinstance(dec, ast.Call):
            func = dec.func
            attr = ""
            if isinstance(func, ast.Attribute):
                attr = func.attr.lower()
            elif isinstance(func, ast.Name):
                attr = func.id.lower()
            
            if attr in {"get", "post", "put", "delete", "patch", "route", "api_route"}:
                route_path = ""
                if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                    route_path = dec.args[0].value
                return True, attr, route_path
        elif isinstance(dec, ast.Attribute) and dec.attr.lower() in {"route", "get", "post", "put", "delete", "patch"}:
            return True, dec.attr.lower(), ""
        return False, "", ""

    def _check_missing_rate_limiting(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """
        SAST-009 (CWE-770): Missing API Rate Limiting.
        Identifies state-changing or sensitive API routes that lack rate-limiting decorators or middleware.
        """
        is_route = False
        route_attr = ""
        route_path = ""
        has_rate_limit = False

        for dec in node.decorator_list:
            is_r, attr, path = self._is_route_decorator(dec)
            if is_r:
                is_route = True
                route_attr = attr
                route_path = path

            # Check if rate limiter decorator is attached (e.g. @limiter.limit(...), @rate_limit, @ratelimit)
            dec_str = ""
            if isinstance(dec, ast.Call):
                if isinstance(dec.func, ast.Attribute):
                    dec_str = dec.func.attr.lower()
                elif isinstance(dec.func, ast.Name):
                    dec_str = dec.func.id.lower()
            elif isinstance(dec, ast.Attribute):
                dec_str = dec.attr.lower()
            elif isinstance(dec, ast.Name):
                dec_str = dec.id.lower()

            if "limit" in dec_str or "throttle" in dec_str or "ratelimit" in dec_str:
                has_rate_limit = True

        if not is_route or has_rate_limit:
            return

        # Check if sensitive or state-modifying endpoint
        sensitive_keywords = {
            "login", "auth", "token", "register", "signup", "reset", "password",
            "otp", "pay", "checkout", "upload", "submit", "transfer", "api"
        }
        func_name_lower = node.name.lower()
        path_lower = route_path.lower()

        is_sensitive = (
            route_attr in {"post", "put", "delete", "patch"}
            or any(kw in func_name_lower for kw in sensitive_keywords)
            or any(kw in path_lower for kw in sensitive_keywords)
        )

        if is_sensitive:
            snippet = self._get_snippet(node)
            self.findings.append(
                Finding(
                    rule_id="SAST-009",
                    title="Missing API Rate Limiting on Sensitive Endpoint",
                    description=(
                        f"Route '{node.name}' handles sensitive or state-mutating requests without rate limiting. "
                        "Unrestricted endpoints are vulnerable to credential stuffing, spamming, and Denial-of-Service (DoS)."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    category=Category.SAST,
                    location=Location(
                        file_path=self.file_path_str,
                        line_start=node.lineno,
                        snippet=snippet,
                    ),
                    cwe="CWE-770",
                    remediation=RemediationRecipe(
                        recipe_id="RECIPE-ADD-RATE-LIMIT",
                        title="Add rate limiting decorator (@limiter.limit)",
                        description="Decorate sensitive endpoints with @limiter.limit('5/minute') or apply API gateway throttling.",
                        target_line_start=node.lineno,
                        can_auto_fix=False,
                    ),
                )
            )

    def _check_unbounded_file_upload(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """
        SAST-010 (CWE-400): Missing File Upload Size Limit.
        Detects file upload handlers that do not enforce a maximum payload/file size check.
        """
        has_file_upload = False

        # 1. FastAPI UploadFile / File parameter
        for arg in node.args.args:
            if arg.annotation:
                if isinstance(arg.annotation, ast.Name) and arg.annotation.id in {"UploadFile", "File"}:
                    has_file_upload = True
                    break
                elif isinstance(arg.annotation, ast.Attribute) and arg.annotation.attr in {"UploadFile", "File"}:
                    has_file_upload = True
                    break

        # 2. Flask request.files access in function body
        if not has_file_upload:
            for subnode in ast.walk(node):
                if (
                    isinstance(subnode, ast.Attribute)
                    and subnode.attr == "files"
                    and isinstance(subnode.value, ast.Name)
                    and subnode.value.id == "request"
                ):
                    has_file_upload = True
                    break

        if not has_file_upload:
            return

        # Check if size validation exists in the function
        has_size_check = False
        for subnode in ast.walk(node):
            if isinstance(subnode, ast.Attribute) and subnode.attr in {
                "size", "content_length", "MAX_CONTENT_LENGTH", "max_size", "file_size"
            }:
                has_size_check = True
                break
            if isinstance(subnode, ast.Name) and subnode.id in {
                "MAX_FILE_SIZE", "MAX_UPLOAD_SIZE", "MAX_CONTENT_LENGTH", "MAX_SIZE", "max_bytes"
            }:
                has_size_check = True
                break
            # e.g. file.read(MAX_SIZE) with argument limit
            if (
                isinstance(subnode, ast.Call)
                and isinstance(subnode.func, ast.Attribute)
                and subnode.func.attr == "read"
                and len(subnode.args) > 0
            ):
                has_size_check = True
                break

        if not has_size_check:
            snippet = self._get_snippet(node)
            self.findings.append(
                Finding(
                    rule_id="SAST-010",
                    title="Missing File Upload Size Limit (DoS / Storage Exhaustion Risk)",
                    description=(
                        f"File upload handler '{node.name}' does not enforce a maximum file size limit. "
                        "An attacker can upload arbitrarily large files to exhaust server memory, disk storage, or bandwidth."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    category=Category.SAST,
                    location=Location(
                        file_path=self.file_path_str,
                        line_start=node.lineno,
                        snippet=snippet,
                    ),
                    cwe="CWE-400",
                    remediation=RemediationRecipe(
                        recipe_id="RECIPE-UPLOAD-SIZE-LIMIT",
                        title="Enforce maximum file upload size limit",
                        description="Validate file size before processing or set MAX_CONTENT_LENGTH on web framework configuration.",
                        target_line_start=node.lineno,
                        can_auto_fix=False,
                    ),
                )
            )

    def _check_bola_idor(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """
        SAST-011 (CWE-639): Broken Object Level Authorization (BOLA / IDOR).
        Detects routes that take an object/user ID parameter and query databases without checking ownership against the session.
        """
        is_route = any(self._is_route_decorator(dec)[0] for dec in node.decorator_list)
        if not is_route:
            return

        id_param_names = {
            "id", "user_id", "account_id", "order_id", "doc_id", "profile_id",
            "report_id", "file_id", "customer_id", "item_id", "record_id"
        }
        matched_id_params = [
            arg.arg for arg in node.args.args if arg.arg.lower() in id_param_names
        ]
        if not matched_id_params:
            return

        performs_lookup = False
        has_ownership_check = False

        for subnode in ast.walk(node):
            # Check user session / authentication context identifiers
            if isinstance(subnode, ast.Name) and subnode.id in {
                "current_user", "auth_user", "request_user", "session_user",
                "token_user", "user_session", "authenticated_user"
            }:
                has_ownership_check = True
            elif (
                isinstance(subnode, ast.Attribute)
                and isinstance(subnode.value, ast.Name)
                and subnode.value.id in {"request", "g"}
                and subnode.attr in {"user", "auth", "identity"}
            ):
                has_ownership_check = True
            elif (
                isinstance(subnode, ast.Subscript)
                and isinstance(subnode.value, ast.Name)
                and subnode.value.id == "session"
            ):
                has_ownership_check = True

            # Check DB lookup invocation
            if isinstance(subnode, ast.Call) and isinstance(subnode.func, ast.Attribute):
                if subnode.func.attr in {"get", "filter", "filter_by", "find_one", "find", "first", "all", "execute"}:
                    for arg in subnode.args:
                        if isinstance(arg, ast.Name) and arg.id in matched_id_params:
                            performs_lookup = True
                        elif isinstance(arg, ast.Compare):
                            for comp_node in ast.walk(arg):
                                if isinstance(comp_node, ast.Name) and comp_node.id in matched_id_params:
                                    performs_lookup = True
                    for kw in subnode.keywords:
                        if (
                            (isinstance(kw.value, ast.Name) and kw.value.id in matched_id_params)
                            or kw.arg in matched_id_params
                        ):
                            performs_lookup = True

        if performs_lookup and not has_ownership_check:
            snippet = self._get_snippet(node)
            self.findings.append(
                Finding(
                    rule_id="SAST-011",
                    title="Potential Broken Object Level Authorization (BOLA / IDOR)",
                    description=(
                        f"Route '{node.name}' fetches database records directly using '{', '.join(matched_id_params)}' "
                        "without verifying ownership against the authenticated user session (IDOR vulnerability)."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    category=Category.SAST,
                    location=Location(
                        file_path=self.file_path_str,
                        line_start=node.lineno,
                        snippet=snippet,
                    ),
                    cwe="CWE-639",
                    remediation=RemediationRecipe(
                        recipe_id="RECIPE-BOLA-AUTH-CHECK",
                        title="Verify resource ownership against current_user",
                        description="Ensure queries filter by both resource ID and current authenticated user ID.",
                        target_line_start=node.lineno,
                        can_auto_fix=False,
                    ),
                )
            )

    def _check_verbose_error_leakage(self, node: ast.ExceptHandler) -> None:
        """
        SAST-012 (CWE-209): Verbose Error or Traceback Leakage in Response.
        Detects exception handlers that leak raw exception strings or tracebacks in responses.
        """
        exc_var_name = node.name

        for subnode in ast.walk(node):
            # 1. Traceback format/print in exception handler
            if isinstance(subnode, ast.Call) and isinstance(subnode.func, ast.Attribute):
                if (
                    isinstance(subnode.func.value, ast.Name)
                    and subnode.func.value.id == "traceback"
                    and subnode.func.attr in {"format_exc", "print_exc"}
                ):
                    snippet = self._get_snippet(node)
                    self.findings.append(
                        Finding(
                            rule_id="SAST-012",
                            title="Verbose Stack Trace Leakage in Exception Handler",
                            description=(
                                "Invocation of traceback.format_exc() or traceback.print_exc() in exception handler "
                                "risks exposing internal execution traces, file paths, and system details."
                            ),
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            category=Category.SAST,
                            location=Location(
                                file_path=self.file_path_str,
                                line_start=node.lineno,
                                snippet=snippet,
                            ),
                            cwe="CWE-209",
                            remediation=RemediationRecipe(
                                recipe_id="RECIPE-LOG-GENERIC-ERROR",
                                title="Use internal logger and return generic error message",
                                description="Log traceback to private server logs and return generic sanitized message to callers.",
                                target_line_start=node.lineno,
                                can_auto_fix=False,
                            ),
                        )
                    )
                    return

            # 2. Raw exception string str(e) returned in response
            if exc_var_name and isinstance(subnode, ast.Return) and subnode.value:
                for val_node in ast.walk(subnode.value):
                    if (
                        isinstance(val_node, ast.Call)
                        and isinstance(val_node.func, ast.Name)
                        and val_node.func.id in {"str", "repr"}
                    ):
                        if (
                            val_node.args
                            and isinstance(val_node.args[0], ast.Name)
                            and val_node.args[0].id == exc_var_name
                        ):
                            snippet = self._get_snippet(node)
                            self.findings.append(
                                Finding(
                                    rule_id="SAST-012",
                                    title="Verbose Exception Leakage in Return Response",
                                    description=(
                                        f"Raw exception string str({exc_var_name}) returned directly in response. "
                                        "Exposes internal database errors, schema details, or third-party API keys to users."
                                    ),
                                    severity=Severity.MEDIUM,
                                    confidence=Confidence.HIGH,
                                    category=Category.SAST,
                                    location=Location(
                                        file_path=self.file_path_str,
                                        line_start=node.lineno,
                                        snippet=snippet,
                                    ),
                                    cwe="CWE-209",
                                    remediation=RemediationRecipe(
                                        recipe_id="RECIPE-LOG-GENERIC-ERROR",
                                        title="Return generic error message to client",
                                        description="Catch exception, log details securely, and return a sanitized error message.",
                                        target_line_start=node.lineno,
                                        can_auto_fix=False,
                                    ),
                                )
                            )
                            return

    def _check_minor_consent_in_model(self, node: ast.ClassDef) -> None:
        """
        MISC-004 (CWE-284): Missing Minor Age Verification Gate in Registration Model.
        Detects user registration models collecting credentials without verifying age or parental consent (DPDP Act compliance).
        """
        class_name_lower = node.name.lower()
        if any(kw in class_name_lower for kw in ["signup", "sign_up", "register", "registration", "createuser"]):
            field_names = set()
            for item in node.body:
                if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                    field_names.add(item.target.id.lower())
                elif isinstance(item, ast.Assign):
                    for t in item.targets:
                        if isinstance(t, ast.Name):
                            field_names.add(t.id.lower())

            has_auth_fields = (
                ("password" in field_names or "pwd" in field_names)
                and ("email" in field_names or "username" in field_names or "user" in field_names or "phone" in field_names)
            )

            if has_auth_fields:
                age_fields = {
                    "age", "dob", "date_of_birth", "birth_date", "parent_consent",
                    "parental_consent", "guardian_consent", "is_minor", "is_18", "is_adult"
                }
                if not any(f in age_fields for f in field_names):
                    snippet = self._get_snippet(node)
                    self.findings.append(
                        Finding(
                            rule_id="MISC-004",
                            title="Missing Minor Age Verification Gate in Registration Model",
                            description=(
                                f"User onboarding model '{node.name}' registers users without verifying age or "
                                "obtaining verifiable parental consent for minors (DPDP Act 2023 Section 9 compliance risk)."
                            ),
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            category=Category.MISCONFIG,
                            location=Location(
                                file_path=self.file_path_str,
                                line_start=node.lineno,
                                snippet=snippet,
                            ),
                            cwe="CWE-284",
                            remediation=RemediationRecipe(
                                recipe_id="RECIPE-ADD-AGE-GATE",
                                title="Add age verification and parental consent field",
                                description="Incorporate age or parental consent checks to comply with child privacy laws.",
                                target_line_start=node.lineno,
                                can_auto_fix=False,
                            ),
                        )
                    )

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

    def _check_insecure_cookie(self, node: ast.Call) -> None:
        """
        SAST-013 (CWE-1004, CWE-614): Insecure Cookie Configuration.
        Detects set_cookie() calls missing httponly=True, secure=True, or samesite.
        """
        func = node.func
        is_set_cookie = False
        if isinstance(func, ast.Attribute) and func.attr == "set_cookie":
            is_set_cookie = True
        elif isinstance(func, ast.Name) and func.id == "set_cookie":
            is_set_cookie = True

        if not is_set_cookie:
            return

        httponly_ok = False
        secure_ok = False
        samesite_ok = False

        for kw in node.keywords:
            if kw.arg == "httponly":
                if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    httponly_ok = True
            elif kw.arg == "secure":
                if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    secure_ok = True
            elif kw.arg == "samesite":
                if isinstance(kw.value, ast.Constant) and kw.value.value is not None and str(kw.value.value).lower() in {"lax", "strict"}:
                    samesite_ok = True

        missing_flags = []
        if not httponly_ok:
            missing_flags.append("httponly=True (XSS cookie theft risk)")
        if not secure_ok:
            missing_flags.append("secure=True (cleartext transmission risk)")
        if not samesite_ok:
            missing_flags.append("samesite='Lax'|'Strict' (CSRF risk)")

        if missing_flags:
            snippet = self._get_snippet(node)
            self.findings.append(
                Finding(
                    rule_id="SAST-013",
                    title=f"Insecure Session Cookie Flags ({', '.join(missing_flags[:2])})",
                    description=f"Call to set_cookie() is missing security attributes: {'; '.join(missing_flags)}.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    category=Category.SAST,
                    location=Location(
                        file_path=self.file_path_str,
                        line_start=node.lineno,
                        snippet=snippet,
                    ),
                    cwe="CWE-1004",
                    remediation=RemediationRecipe(
                        recipe_id="RECIPE-SECURE-COOKIE",
                        title="Add httponly=True, secure=True, and samesite='Lax'",
                        description="Set httponly=True to protect against XSS token theft, secure=True for HTTPS only, and samesite='Lax' to defend against CSRF.",
                        target_line_start=node.lineno,
                        can_auto_fix=True,
                    ),
                )
            )

    def _check_sql_injection(self, node: ast.Call) -> None:
        """
        SAST-014 (CWE-89): SQL Injection via Unparameterized Query Execution.
        Detects dynamic query formatting (f-strings, % formatting, concatenation) in database execute() methods.
        """
        func = node.func
        is_db_exec = False
        if isinstance(func, ast.Attribute) and func.attr in {"execute", "executemany", "raw"}:
            is_db_exec = True
        elif isinstance(func, ast.Name) and func.id in {"execute", "raw"}:
            is_db_exec = True

        if not is_db_exec or not node.args:
            return

        first_arg = node.args[0]
        is_dynamic_query = False
        sql_keywords = {"select", "insert", "update", "delete", "drop", "alter", "create", "from", "where", "union"}

        # 1. f-string: ast.JoinedStr
        if isinstance(first_arg, ast.JoinedStr):
            for part in first_arg.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    words = set(re.findall(r"\w+", part.value.lower()))
                    if words & sql_keywords:
                        is_dynamic_query = True
                        break

        # 2. String formatting %: ast.BinOp (Mod) or + (Add)
        elif isinstance(first_arg, ast.BinOp):
            def _get_literals(b_node: ast.AST) -> list[str]:
                lits = []
                if isinstance(b_node, ast.Constant) and isinstance(b_node.value, str):
                    lits.append(b_node.value)
                elif isinstance(b_node, ast.BinOp):
                    lits.extend(_get_literals(b_node.left))
                    lits.extend(_get_literals(b_node.right))
                return lits

            literals = _get_literals(first_arg)
            combined_text = " ".join(literals).lower()
            words = set(re.findall(r"\w+", combined_text))
            if words & sql_keywords:
                is_dynamic_query = True

        # 3. String .format(...) call
        elif isinstance(first_arg, ast.Call) and isinstance(first_arg.func, ast.Attribute):
            if first_arg.func.attr == "format":
                if isinstance(first_arg.func.value, ast.Constant) and isinstance(first_arg.func.value.value, str):
                    words = set(re.findall(r"\w+", first_arg.func.value.value.lower()))
                    if words & sql_keywords:
                        is_dynamic_query = True

        if is_dynamic_query:
            snippet = self._get_snippet(node)
            self.findings.append(
                Finding(
                    rule_id="SAST-014",
                    title="SQL Injection via Unparameterized Query Execution",
                    description=(
                        "SQL query is constructed using dynamic string formatting or interpolation in execute(). "
                        "Untrusted input can alter query logic, leading to data exfiltration or unauthorized database modification."
                    ),
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    category=Category.SAST,
                    location=Location(
                        file_path=self.file_path_str,
                        line_start=node.lineno,
                        snippet=snippet,
                    ),
                    cwe="CWE-89",
                    remediation=RemediationRecipe(
                        recipe_id="RECIPE-PARAMETRIZED-SQL",
                        title="Use parameterized SQL queries",
                        description="Replace string formatting with parameterized placeholders ('%s' or '?') and pass query variables as parameters.",
                        target_line_start=node.lineno,
                        can_auto_fix=False,
                    ),
                )
            )

    def _check_path_traversal(self, node: ast.Call) -> None:
        """
        SAST-015 (CWE-22): Path Traversal in File Operations.
        Detects user-controlled or dynamically concatenated paths passed into open(), os.remove(), or send_file() without path boundary validation.
        """
        func = node.func
        is_file_op = False
        if isinstance(func, ast.Name) and func.id in {"open", "send_file"}:
            is_file_op = True
        elif isinstance(func, ast.Attribute):
            if isinstance(func.value, ast.Name) and func.value.id in {"os", "shutil"} and func.attr in {"remove", "unlink", "rmdir", "rmtree", "listdir", "scandir"}:
                is_file_op = True
            elif func.attr in {"send_file", "FileResponse", "read_text"}:
                is_file_op = True

        if not is_file_op or not node.args:
            return

        first_arg = node.args[0]
        is_dynamic_path = False
        if isinstance(first_arg, ast.JoinedStr):
            is_dynamic_path = True
        elif isinstance(first_arg, ast.BinOp) and isinstance(first_arg.op, ast.Add):
            is_dynamic_path = True
        elif isinstance(first_arg, ast.Name) and first_arg.id not in {"self", "cls"}:
            if any(kw in first_arg.id.lower() for kw in ["file", "path", "name", "target", "doc", "upload", "user", "image"]):
                is_dynamic_path = True

        if not is_dynamic_path:
            return

        line_idx = getattr(node, "lineno", 1) - 1
        start_window = max(0, line_idx - 15)
        surrounding_text = "\n".join(self.source_lines[start_window : line_idx + 1])
        has_containment = any(kw in surrounding_text for kw in ["abspath", "resolve", "secure_filename", "safe_join", "commonpath", "commonprefix", "is_relative_to", "basename", "startswith"])

        if not has_containment:
            snippet = self._get_snippet(node)
            self.findings.append(
                Finding(
                    rule_id="SAST-015",
                    title="Path Traversal Risk in File Operation (Unsanitized User Path)",
                    description=(
                        "Filesystem operation receives dynamic path without canonical containment validation (e.g. resolve() or abspath). "
                        "An attacker using '../' dot-dot sequences can read or delete arbitrary host files."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    category=Category.SAST,
                    location=Location(
                        file_path=self.file_path_str,
                        line_start=node.lineno,
                        snippet=snippet,
                    ),
                    cwe="CWE-22",
                    remediation=RemediationRecipe(
                        recipe_id="RECIPE-SECURE-PATH",
                        title="Enforce canonical path boundary containment",
                        description="Validate that Path(target).resolve() is within the allowed base directory before accessing the filesystem.",
                        target_line_start=node.lineno,
                        can_auto_fix=False,
                    ),
                )
            )

    def _check_xss_template_injection(self, node: ast.Call) -> None:
        """
        SAST-016 (CWE-79): Cross-Site Scripting (XSS) via Unsafe HTML / Template Rendering.
        Detects dynamic strings or unescaped variables passed to render_template_string, Markup, or HTMLResponse.
        """
        func = node.func
        is_xss_sink = False
        sink_name = ""

        if isinstance(func, ast.Name):
            if func.id in {"render_template_string", "Markup", "HTMLResponse", "raw_html"}:
                is_xss_sink = True
                sink_name = func.id
        elif isinstance(func, ast.Attribute):
            if func.attr in {"render_template_string", "Markup", "HTMLResponse", "raw_html"}:
                is_xss_sink = True
                sink_name = func.attr

        if not is_xss_sink or not node.args:
            return

        first_arg = node.args[0]
        is_dynamic = False
        if isinstance(first_arg, (ast.JoinedStr, ast.BinOp)):
            is_dynamic = True
        elif isinstance(first_arg, ast.Name) and first_arg.id not in {"self", "cls", "TEMPLATE"}:
            is_dynamic = True
        elif isinstance(first_arg, ast.Call) and isinstance(first_arg.func, ast.Attribute):
            if first_arg.func.attr == "format":
                is_dynamic = True

        if is_dynamic:
            snippet = self._get_snippet(node)
            if "escape" in snippet:
                return

            self.findings.append(
                Finding(
                    rule_id="SAST-016",
                    title=f"Cross-Site Scripting (XSS) via Unsafe HTML / Template Rendering ({sink_name})",
                    description=(
                        f"Direct rendering of dynamic string into {sink_name} without HTML escaping "
                        "allows attackers to inject malicious script tags and steal session cookies or credentials."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    category=Category.SAST,
                    location=Location(
                        file_path=self.file_path_str,
                        line_start=node.lineno,
                        snippet=snippet,
                    ),
                    cwe="CWE-79",
                    remediation=RemediationRecipe(
                        recipe_id="RECIPE-ESCAPE-HTML",
                        title="Sanitize with html.escape() or use static templates",
                        description="Escape user variables with html.escape() or load static template files with Jinja2 auto-escaping enabled.",
                        target_line_start=node.lineno,
                        can_auto_fix=False,
                    ),
                )
            )
