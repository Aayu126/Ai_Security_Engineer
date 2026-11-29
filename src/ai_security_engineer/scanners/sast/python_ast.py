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
        # Module-level variable assignments (visible across functions)
        self.module_vars: dict[str, ast.AST] = {}
        # Stack of function-level local scopes for strict intra-procedural scope isolation
        self.scope_stack: list[dict[str, ast.AST]] = []

    @property
    def local_vars(self) -> dict[str, ast.AST]:
        """Backward-compatible access to current scope."""
        if self.scope_stack:
            return self.scope_stack[-1]
        return self.module_vars

    def _get_snippet(self, node: ast.AST) -> str:
        line_idx = getattr(node, "lineno", 1) - 1
        if 0 <= line_idx < len(self.source_lines):
            return self.source_lines[line_idx].strip()
        return ""

    def _set_scoped_var(self, name: str, val: ast.AST) -> None:
        """Assign variable in current function scope or module scope."""
        if self.scope_stack:
            self.scope_stack[-1][name] = val
        else:
            self.module_vars[name] = val

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._set_scoped_var(target.id, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name) and node.value:
            self._set_scoped_var(node.target.id, node.value)
        self.generic_visit(node)

    def _lookup_var(self, name: str) -> Optional[ast.AST]:
        """Look up variable in current scope stack (innermost first) or module constants."""
        for scope in reversed(self.scope_stack):
            if name in scope:
                return scope[name]
        return self.module_vars.get(name)

    def _resolve_node(self, node: ast.AST, depth: int = 0) -> ast.AST:
        """Resolve an AST node through scoped variable assignment if applicable (bounded depth)."""
        if depth > 5:
            return node
        if isinstance(node, ast.Name):
            resolved = self._lookup_var(node.id)
            if resolved is not None and resolved is not node:
                return self._resolve_node(resolved, depth + 1)
        return node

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
        # Push isolated function-level local scope
        self.scope_stack.append({})
        try:
            self._check_function_routes_and_security(node)
            self.generic_visit(node)
        finally:
            self.scope_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        # Push isolated function-level local scope
        self.scope_stack.append({})
        try:
            self._check_function_routes_and_security(node)
            self.generic_visit(node)
        finally:
            self.scope_stack.pop()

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

    def _has_auth_decorator(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        """Check if function is guarded by an authentication/authorization decorator."""
        for dec in node.decorator_list:
            dec_name = ""
            if isinstance(dec, ast.Name):
                dec_name = dec.id.lower()
            elif isinstance(dec, ast.Attribute):
                dec_name = dec.attr.lower()
            elif isinstance(dec, ast.Call):
                if isinstance(dec.func, ast.Name):
                    dec_name = dec.func.id.lower()
                elif isinstance(dec.func, ast.Attribute):
                    dec_name = dec.func.attr.lower()
            if any(term in dec_name for term in ["auth", "login", "perm", "role", "guard", "protect", "owner"]):
                return True
        return False

    def _has_auth_dependency(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        """Check if FastAPI Depends/Security provides authentication context."""
        all_defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
        for d in all_defaults:
            if isinstance(d, ast.Call):
                func_name = ""
                if isinstance(d.func, ast.Name):
                    func_name = d.func.id
                elif isinstance(d.func, ast.Attribute):
                    func_name = d.func.attr
                if func_name in {"Depends", "Security"}:
                    return True
        return False

    PRIVATE_ENTITIES = {
        "order", "invoice", "billing", "payment", "user", "account",
        "profile", "document", "cart", "review", "message", "notification",
        "report", "medical", "patient", "file", "ticket", "userproduct",
        "credential", "secret", "card", "transaction", "subscription",
        "statement", "audit", "record", "claim", "policy", "payroll"
    }

    def _check_bola_idor(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """
        SAST-011 (CWE-639): Broken Object Level Authorization (BOLA / IDOR).
        Detects routes that take an object/user ID parameter and query databases without checking ownership against the session.
        """
        is_route = any(self._is_route_decorator(dec)[0] for dec in node.decorator_list)
        if not is_route:
            return

        # Collect parameters that look like private object identifiers
        matched_id_params = []
        for arg in node.args.args:
            name = arg.arg.lower()
            if name in {"session_id", "request_id", "correlation_id", "trace_id"}:
                continue
            if name.endswith("_id") or name.endswith("_uuid") or name in {"id", "uuid", "key"}:
                matched_id_params.append(arg.arg)

        if not matched_id_params:
            return

        has_auth_dec = self._has_auth_decorator(node)
        has_auth_dep = self._has_auth_dependency(node)
        has_auth_param = any(
            arg.arg.lower() in {"current_user", "auth_user", "authenticated_user", "user_session", "session_user", "user"}
            for arg in node.args.args
        )
        is_authenticated = has_auth_dec or has_auth_dep or has_auth_param

        fn_name_lower = node.name.lower()
        param_names_lower = " ".join(matched_id_params).lower()

        targets_private_entity = any(
            entity in fn_name_lower or entity in param_names_lower
            for entity in self.PRIVATE_ENTITIES
        )

        performs_lookup = False
        has_ownership_check = False
        has_public_filter = False

        db_lookup_methods = {"get", "filter", "filter_by", "find_one", "find", "first", "all", "execute", "where"}

        for subnode in ast.walk(node):
            # Check model name in queries, e.g. UserProduct.query, Order.filter, db.query(Invoice)
            if isinstance(subnode, ast.Attribute) and isinstance(subnode.value, ast.Name):
                receiver_lower = subnode.value.id.lower()
                if any(entity in receiver_lower for entity in self.PRIVATE_ENTITIES):
                    targets_private_entity = True
            elif isinstance(subnode, ast.Call) and isinstance(subnode.func, ast.Attribute) and subnode.func.attr == "query":
                for q_arg in subnode.args:
                    if isinstance(q_arg, ast.Name) and any(entity in q_arg.id.lower() for entity in self.PRIVATE_ENTITIES):
                        targets_private_entity = True

            # Check DB lookup invocation
            if isinstance(subnode, ast.Call) and isinstance(subnode.func, ast.Attribute):
                if subnode.func.attr in db_lookup_methods:
                    for arg in subnode.args:
                        if isinstance(arg, ast.Name) and arg.id in matched_id_params:
                            performs_lookup = True
                        elif isinstance(arg, ast.Compare):
                            for comp_node in ast.walk(arg):
                                if isinstance(comp_node, ast.Name) and comp_node.id in matched_id_params:
                                    performs_lookup = True
                                if isinstance(comp_node, ast.Attribute) and comp_node.attr in {"is_public", "public"}:
                                    has_public_filter = True
                    for kw in subnode.keywords:
                        if (
                            (isinstance(kw.value, ast.Name) and kw.value.id in matched_id_params)
                            or kw.arg in matched_id_params
                        ):
                            performs_lookup = True
                        if kw.arg in {"is_public", "public"}:
                            if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                has_public_filter = True
                        elif kw.arg in {"visibility", "access"}:
                            if isinstance(kw.value, ast.Constant) and str(kw.value.value).lower() == "public":
                                has_public_filter = True
                        elif kw.arg in {"is_published", "published"} and not targets_private_entity:
                            if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                has_public_filter = True

            # Check genuine ownership checks:
            # 1. Comparison of record field with user session identity: e.g. obj.user_id == current_user.id
            if isinstance(subnode, ast.Compare):
                comp_text = ast.dump(subnode).lower()
                if any(u in comp_text for u in ["current_user", "request_user", "auth_user", "g.user", "request.user", "user_id"]):
                    if any(kw in comp_text for kw in ["user_id", "owner_id", "account_id", "creator_id"]):
                        has_ownership_check = True

            # 2. Query filter keyword checking user ownership: e.g. filter_by(id=item_id, user_id=current_user.id)
            if isinstance(subnode, ast.Call) and isinstance(subnode.func, ast.Attribute) and subnode.func.attr in {"filter", "filter_by", "where"}:
                for kw in subnode.keywords:
                    if kw.arg in {"user_id", "owner_id", "account_id", "creator_id", "user", "owner"}:
                        kw_dump = ast.dump(kw.value).lower()
                        if any(u in kw_dump for u in ["current_user", "user", "request", "session", "g"]):
                            has_ownership_check = True
                for arg in subnode.args:
                    arg_dump = ast.dump(arg).lower()
                    if ("user_id" in arg_dump or "owner_id" in arg_dump) and any(u in arg_dump for u in ["current_user", "user", "request", "session", "g"]):
                        has_ownership_check = True

            # 3. Dedicated authorization guard function call: verify_owner(obj, current_user), check_ownership(...)
            if isinstance(subnode, ast.Call):
                func_id = ""
                if isinstance(subnode.func, ast.Name):
                    func_id = subnode.func.id.lower()
                elif isinstance(subnode.func, ast.Attribute):
                    func_id = subnode.func.attr.lower()
                if any(guard in func_id for guard in ["check_owner", "verify_owner", "is_owner", "assert_owner", "check_permission", "authorize"]):
                    has_ownership_check = True

            # 4. Explicit check on public visibility attribute
            if isinstance(subnode, ast.Attribute) and subnode.attr in {"is_public", "public"}:
                has_public_filter = True

        if not performs_lookup:
            return

        if has_ownership_check:
            return

        # Genuine public content endpoint suppression only when non-sensitive and explicitly verified public
        if not targets_private_entity and has_public_filter:
            return

        # Differentiate confidence: authenticated without ownership check -> MEDIUM, unauthenticated -> HIGH
        confidence = Confidence.MEDIUM if is_authenticated else Confidence.HIGH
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
                confidence=confidence,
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

    SQL_KEYWORDS = {
        "select", "insert", "update", "delete", "drop", "alter",
        "create", "from", "where", "union", "order", "group", "having"
    }

    def _get_binop_literals(self, b_node: ast.AST) -> list[str]:
        lits = []
        if isinstance(b_node, ast.Constant) and isinstance(b_node.value, str):
            lits.append(b_node.value)
        elif isinstance(b_node, ast.BinOp):
            lits.extend(self._get_binop_literals(b_node.left))
            lits.extend(self._get_binop_literals(b_node.right))
        return lits

    def _has_non_constant(self, b_node: ast.AST) -> bool:
        if isinstance(b_node, ast.Constant):
            return False
        if isinstance(b_node, ast.BinOp):
            return self._has_non_constant(b_node.left) or self._has_non_constant(b_node.right)
        return True

    def _is_unsafe_sql_expression(self, expr_node: ast.AST) -> tuple[bool, str]:
        """
        Determines if an expression represents dynamically concatenated/formatted SQL query.
        Returns (is_unsafe, format_type).
        """
        node = self._resolve_node(expr_node)

        # 1. f-string: ast.JoinedStr
        if isinstance(node, ast.JoinedStr):
            has_variable = any(isinstance(v, ast.FormattedValue) for v in node.values)
            if has_variable:
                for part in node.values:
                    if isinstance(part, ast.Constant) and isinstance(part.value, str):
                        words = set(re.findall(r"\w+", part.value.lower()))
                        if words & self.SQL_KEYWORDS:
                            return True, "f-string interpolation"

        # 2. Binary operations: + (concatenation) or % (formatting)
        elif isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Add):
                literals = self._get_binop_literals(node)
                combined_text = " ".join(literals).lower()
                words = set(re.findall(r"\w+", combined_text))
                if words & self.SQL_KEYWORDS and self._has_non_constant(node):
                    return True, "string concatenation (+)"
            elif isinstance(node.op, ast.Mod):
                left = self._resolve_node(node.left)
                if isinstance(left, ast.Constant) and isinstance(left.value, str):
                    words = set(re.findall(r"\w+", left.value.lower()))
                    if words & self.SQL_KEYWORDS:
                        return True, "string modulo (%) formatting"

        # 3. Call to .format(...)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            target = self._resolve_node(node.func.value)
            if isinstance(target, ast.Constant) and isinstance(target.value, str):
                words = set(re.findall(r"\w+", target.value.lower()))
                if words & self.SQL_KEYWORDS and (node.args or node.keywords):
                    return True, "str.format() interpolation"

        # 4. Call to text(...) where inner argument is dynamic SQL
        elif isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            if func_name == "text" and node.args:
                inner_unsafe, inner_reason = self._is_unsafe_sql_expression(node.args[0])
                if inner_unsafe:
                    return True, f"sqlalchemy.text({inner_reason})"

        return False, ""

    def _check_sql_injection(self, node: ast.Call) -> None:
        """
        SAST-014 (CWE-89): SQL Injection via Unparameterized Query Execution.
        Detects dynamic query formatting (f-strings, % formatting, concatenation) in database
        execute() methods or SQLAlchemy text() constructors.
        """
        func = node.func
        is_sql_sink = False
        sink_name = ""

        db_methods = {"execute", "executemany", "raw", "execute_sql"}
        if isinstance(func, ast.Attribute) and func.attr in db_methods:
            is_sql_sink = True
            sink_name = f".{func.attr}()"
        elif isinstance(func, ast.Name) and func.id in db_methods:
            is_sql_sink = True
            sink_name = f"{func.id}()"
        elif (isinstance(func, ast.Name) and func.id == "text") or (isinstance(func, ast.Attribute) and func.attr == "text"):
            is_sql_sink = True
            sink_name = "text()"

        if not is_sql_sink or not node.args:
            return

        first_arg = node.args[0]
        is_unsafe, format_type = self._is_unsafe_sql_expression(first_arg)

        if is_unsafe:
            snippet = self._get_snippet(node)
            self.findings.append(
                Finding(
                    rule_id="SAST-014",
                    title="SQL Injection via Unparameterized Query Execution",
                    description=(
                        f"SQL query is constructed using dynamic {format_type} in {sink_name}. "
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
                        description="Replace string formatting with parameterized placeholders ('%s' or ':param') and pass query variables as parameters.",
                        target_line_start=node.lineno,
                        can_auto_fix=False,
                    ),
                )
            )

    def _is_trusted_base_dir(self, node: ast.AST) -> bool:
        """
        Check if an AST expression represents a trusted base directory.
        Trusted: uppercase constant identifier (BASE_DIR, UPLOAD_DIR), string constant, or Path resolution of constant.
        Untrusted: function parameters (user_dir, folder, path, untrusted_dir, upload_folder).
        """
        resolved = self._resolve_node(node)
        if isinstance(resolved, ast.Constant) and isinstance(resolved.value, str):
            # String literal directory, e.g. "/var/app/uploads"
            return not (".." in resolved.value)
        if isinstance(resolved, ast.Name):
            # Check uppercase naming convention (module constant) or registered module-level variable
            if resolved.id.isupper() or resolved.id in self.module_vars:
                return True
            # Reject lowercase function parameters / variables
            return False
        if isinstance(resolved, ast.Call):
            func = resolved.func
            func_name = ""
            if isinstance(func, ast.Name):
                func_name = func.id
            elif isinstance(func, ast.Attribute):
                func_name = func.attr
            if func_name in {"resolve", "absolute", "abspath", "realpath", "Path", "str"}:
                inner = getattr(func, "value", None) or (resolved.args[0] if resolved.args else None)
                if inner:
                    return self._is_trusted_base_dir(inner)
        return False

    def _is_joined_to_trusted_base(self, node: ast.AST) -> tuple[bool, bool]:
        """
        Determine if a path is constructed by joining onto a base directory.
        Returns (is_joined, is_base_trusted).
        """
        resolved = self._resolve_node(node)
        # 1. Path division: BASE_DIR / clean_name
        if isinstance(resolved, ast.BinOp):
            if isinstance(resolved.op, ast.Div):
                is_base_trusted = self._is_trusted_base_dir(resolved.left)
                return True, is_base_trusted
            elif isinstance(resolved.op, ast.Add):
                is_base_trusted = self._is_trusted_base_dir(resolved.left)
                return True, is_base_trusted

        # 2. os.path.join(base_dir, clean_name) or Path.joinpath
        elif isinstance(resolved, ast.Call):
            func = resolved.func
            func_name = ""
            if isinstance(func, ast.Attribute):
                func_name = func.attr
                if func_name == "joinpath":
                    is_base_trusted = self._is_trusted_base_dir(func.value)
                    return True, is_base_trusted
            elif isinstance(func, ast.Name):
                func_name = func.id

            if func_name in {"join", "joinpath"} and resolved.args:
                is_base_trusted = self._is_trusted_base_dir(resolved.args[0])
                return True, is_base_trusted

        return False, False

    def _is_path_containment_checked(self, node: ast.AST, target_arg: Optional[ast.AST] = None) -> bool:
        """
        Check if verified path boundary canonicalization/containment is enforced.
        - Canonical containment (is_relative_to, commonpath) or trailing-separator prefix check is accepted.
        - safe_join(BASE_DIR, ...) is accepted only when its result is actually the opened target.
        - Filename sanitization (secure_filename, basename) alone is NOT accepted; it must be joined to a trusted base directory.
        """
        line_idx = getattr(node, "lineno", 1) - 1
        start_window = max(0, line_idx - 25)
        surrounding_text = "\n".join(self.source_lines[start_window : line_idx + 1])

        # 1. Canonical containment methods:
        # is_relative_to enforces exact directory boundary containment
        # commonpath enforces exact path component boundary
        if "is_relative_to" in surrounding_text or "commonpath" in surrounding_text:
            return True

        # 2. Separator-enforced prefix check:
        # Must enforce a trailing directory separator (e.g., + os.sep or + "/" or + "\\")
        # to prevent prefix collisions like /var/app/uploads vs /var/app/uploads_evil
        sep_patterns = [
            r'startswith\s*\([^)]*[\+\,]\s*["\'][\/\\]["\']\s*\)',
            r'startswith\s*\([^)]*[\+\,]\s*os\.sep\s*\)',
            r'startswith\s*\([^)]*[\+\,]\s*os\.path\.sep\s*\)',
            r'startswith\s*\(\s*f["\'][^"\']*[\/\\]["\']\s*\)',
            r'startswith\s*\(\s*["\'][^"\']*[\/\\]["\']\s*\)',
        ]
        for pat in sep_patterns:
            if re.search(pat, surrounding_text):
                return True

        # 3. safe_join verification:
        # Verify that safe_join is used AND its result is the target being opened
        if "safe_join" in surrounding_text:
            if target_arg is not None:
                resolved_target = self._resolve_node(target_arg)
                if isinstance(resolved_target, ast.Call):
                    func_name = ""
                    if isinstance(resolved_target.func, ast.Name):
                        func_name = resolved_target.func.id
                    elif isinstance(resolved_target.func, ast.Attribute):
                        func_name = resolved_target.func.attr
                    if func_name == "safe_join":
                        if resolved_target.args and self._is_trusted_base_dir(resolved_target.args[0]):
                            return True
            else:
                return True

        # 4. Filename sanitization (secure_filename or basename) + Trusted Base Directory:
        # Sanitization ALONE is not containment.
        # It is only safe when the target is confirmed to be joined to a trusted base directory!
        if ("secure_filename" in surrounding_text or "basename" in surrounding_text) and target_arg is not None:
            resolved_target = self._resolve_node(target_arg)
            is_joined_to_base, base_trusted = self._is_joined_to_trusted_base(resolved_target)
            if is_joined_to_base and base_trusted:
                return True

        # Note: bare resolve(), bare abspath(), commonprefix, and bare startswith(base_dir)
        # without trailing path separator are NOT accepted as safe containment.
        return False

    def _is_dynamic_path(self, expr_node: ast.AST) -> tuple[bool, str]:
        """Determine if an AST expression represents a dynamic / user-provided filesystem path."""
        node = self._resolve_node(expr_node)

        # 1. f-string
        if isinstance(node, ast.JoinedStr):
            if any(isinstance(v, ast.FormattedValue) for v in node.values):
                return True, "f-string path composition"

        # 2. String concatenation (+) or Path division (/)
        elif isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Add) and self._has_non_constant(node):
                return True, "path string concatenation (+)"
            elif isinstance(node.op, ast.Div):
                return True, "Path division (/)"

        # 3. Call to os.path.join, Path.joinpath, or path wrapper functions
        elif isinstance(node, ast.Call):
            func = node.func
            func_name = ""
            if isinstance(func, ast.Attribute):
                func_name = func.attr
                # Method call on dynamic object, e.g. (base / user).resolve()
                if func_name in {"resolve", "absolute"}:
                    is_dyn, reason = self._is_dynamic_path(func.value)
                    if is_dyn:
                        return True, reason
            elif isinstance(func, ast.Name):
                func_name = func.id

            if func_name in {"join", "joinpath"}:
                if any(self._has_non_constant(arg) for arg in node.args):
                    return True, "os.path.join() with dynamic argument"
            elif func_name in {"abspath", "realpath", "normpath", "Path", "str", "basename", "secure_filename"}:
                for arg in node.args:
                    is_dyn, inner_reason = self._is_dynamic_path(arg)
                    if is_dyn:
                        return True, inner_reason

        # 4. Variable with path-like identifier
        elif isinstance(node, ast.Name) and node.id not in {"self", "cls", "None"}:
            if any(kw in node.id.lower() for kw in ["file", "path", "name", "target", "doc", "upload", "user", "image", "item"]):
                return True, f"unvalidated path variable '{node.id}'"

        return False, ""

    def _check_path_traversal(self, node: ast.Call) -> None:
        """
        SAST-015 (CWE-22): Path Traversal in File Operations.
        Detects user-controlled or dynamically concatenated paths passed into open(),
        Path.read_text(), os.remove(), or send_file() without canonical containment checks.
        """
        func = node.func
        is_file_op = False
        op_name = ""

        if isinstance(func, ast.Name) and func.id in {"open", "send_file", "FileResponse"}:
            is_file_op = True
            op_name = func.id
        elif isinstance(func, ast.Attribute):
            if isinstance(func.value, ast.Name) and func.value.id in {"os", "shutil"} and \
               func.attr in {"remove", "unlink", "rmdir", "rmtree", "listdir", "scandir"}:
                is_file_op = True
                op_name = f"{func.value.id}.{func.attr}"
            elif func.attr in {"send_file", "FileResponse", "read_text", "write_text", "read_bytes", "write_bytes", "open"}:
                is_file_op = True
                op_name = func.attr

        if not is_file_op:
            return

        target_arg: Optional[ast.AST] = None
        if node.args:
            target_arg = node.args[0]
        elif isinstance(func, ast.Attribute) and func.attr in {"read_text", "write_text", "read_bytes", "write_bytes", "open"}:
            target_arg = func.value

        if not target_arg:
            return

        first_arg = target_arg
        is_dynamic, reason = self._is_dynamic_path(first_arg)

        if not is_dynamic:
            return

        if self._is_path_containment_checked(node, target_arg):
            return

        snippet = self._get_snippet(node)
        self.findings.append(
            Finding(
                rule_id="SAST-015",
                title="Path Traversal Risk in File Operation (Unsanitized User Path)",
                description=(
                    f"Filesystem operation '{op_name}' receives dynamic path via {reason} without "
                    "canonical containment validation (e.g. is_relative_to(), resolve(), or secure_filename()). "
                    "An attacker using '../' dot-dot sequences can traverse directories to read or modify arbitrary host files."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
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
                    description=(
                        "Validate that Path(target).resolve().is_relative_to(base_dir) before accessing the filesystem. "
                        "Note on residual TOCTOU limitation: Concurrent processes could alter symlinks between validation and open(); "
                        "for high-assurance environments, use file descriptors with O_NOFOLLOW / openat or ensure upload directories disallow symlink creation."
                    ),
                    target_line_start=node.lineno,
                    can_auto_fix=False,
                ),
            )
        )

    def _get_call_full_name(self, call_node: ast.Call) -> str:
        """Helper to get dot-separated name of call function."""
        func = call_node.func
        parts = []
        curr = func
        while isinstance(curr, ast.Attribute):
            parts.append(curr.attr)
            curr = curr.value
        if isinstance(curr, ast.Name):
            parts.append(curr.id)
        parts.reverse()
        return ".".join(parts)

    def _get_escape_call_info(self, val_node: ast.AST) -> tuple[str, bool]:
        """
        Extract escaping function full name and whether quote entities are handled.
        Returns (full_name, has_quote_entities).
        """
        if isinstance(val_node, ast.FormattedValue):
            return self._get_escape_call_info(val_node.value)
        resolved = self._resolve_node(val_node)
        if isinstance(resolved, ast.Call):
            full_name = self._get_call_full_name(resolved).lower()
            has_quote_entities = False
            for kw in resolved.keywords:
                if kw.arg == "entities":
                    kw_dump = ast.dump(kw.value)
                    if '"' in kw_dump or "'" in kw_dump or "quot" in kw_dump:
                        has_quote_entities = True
            if len(resolved.args) >= 2:
                arg_dump = ast.dump(resolved.args[1])
                if '"' in arg_dump or "'" in arg_dump or "quot" in arg_dump:
                    has_quote_entities = True
            return full_name, has_quote_entities
        return "", False

    def _is_verified_html_escaped(self, val_node: ast.AST) -> bool:
        """
        Check if an AST node is a verified, established HTML escape operation.
        Arbitrary functions like clean(), sanitize(), or strip() are NOT trusted.
        """
        if isinstance(val_node, ast.FormattedValue):
            return self._is_verified_html_escaped(val_node.value)
        resolved = self._resolve_node(val_node)
        if isinstance(resolved, ast.Call):
            full_name = self._get_call_full_name(resolved).lower()
            trusted_escapes = {
                "html.escape",
                "markupsafe.escape",
                "django.utils.html.escape",
                "flask.escape",
                "xml.sax.saxutils.escape",
                "bleach.clean",
            }
            if full_name in trusted_escapes:
                return True
            if full_name in {"escape", "escape_html"}:
                return True
        return False

    def _is_unsafe_html_expression(self, expr_node: ast.AST) -> tuple[bool, str]:
        """
        Check if an expression dynamically interpolates unescaped or context-incompatible
        variables into HTML.
        Returns (is_unsafe, reason).
        """
        node = self._resolve_node(expr_node)

        # 1. f-string: ast.JoinedStr
        if isinstance(node, ast.JoinedStr):
            accumulated_text = ""
            for part in node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    accumulated_text += part.value
                elif isinstance(part, ast.FormattedValue):
                    lower_context = accumulated_text.lower()

                    # Check for JavaScript context: <script> ... </script>
                    last_script_open = lower_context.rfind("<script")
                    last_script_close = lower_context.rfind("</script")
                    in_script = (last_script_open != -1 and (last_script_close == -1 or last_script_open > last_script_close))

                    # Check for inline event handler attribute: onclick=, onerror=, onmouseover=
                    in_event_handler = (
                        bool(re.search(r'\bon\w+\s*=\s*\'[^\']*$', lower_context)) or
                        bool(re.search(r'\bon\w+\s*=\s*"[^"]*$', lower_context)) or
                        bool(re.search(r'\bon\w+\s*=\s*[^\s>]*$', lower_context))
                    )

                    # Check for javascript: URL context
                    in_javascript_url = (
                        bool(re.search(r'(?:href|src|action)\s*=\s*\'\s*javascript:[^\']*$', lower_context)) or
                        bool(re.search(r'(?:href|src|action)\s*=\s*"\s*javascript:[^"]*$', lower_context)) or
                        bool(re.search(r'(?:href|src|action)\s*=\s*javascript:[^\s>]*$', lower_context)) or
                        lower_context.rstrip().endswith("javascript:")
                    )

                    # Check for HTML attribute context (e.g. value="...", title='...')
                    last_tag_open = lower_context.rfind("<")
                    last_tag_close = lower_context.rfind(">")
                    in_tag = (last_tag_open != -1 and (last_tag_close == -1 or last_tag_open > last_tag_close))
                    in_attribute = False
                    if in_tag:
                        tag_content = lower_context[last_tag_open:]
                        in_attribute = (
                            bool(re.search(r'=\s*\'[^\']*$', tag_content)) or
                            bool(re.search(r'=\s*"[^"]*$', tag_content))
                        )

                    # Extract escaper function name and quote entity handling
                    call_name, has_quote_entities = self._get_escape_call_info(part.value)

                    # Context 1: Inside <script> (bleach, html.escape, xml escape are all unsafe in JS)
                    if in_script:
                        return True, "variable inside <script> tag (HTML escaping does not prevent XSS in JavaScript execution context)"

                    # Context 2: Inside inline event handler
                    if in_event_handler:
                        return True, "variable inside inline event handler attribute (browser unescapes HTML entities before executing script)"

                    # Context 3: Inside javascript: URL
                    if in_javascript_url:
                        return True, "variable inside javascript: URL context (HTML escaping does not perform URL scheme validation)"

                    # Context 4: Inside quoted HTML attribute
                    if in_attribute:
                        if call_name == "xml.sax.saxutils.escape" and not has_quote_entities:
                            return True, "xml.sax.saxutils.escape() in HTML attribute context does not escape quotes by default, enabling attribute breakout XSS"

                    # Context 5: General HTML body
                    is_escaped = self._is_verified_html_escaped(part.value)
                    if not is_escaped:
                        return True, "f-string with unescaped or unverified sanitized variables"

        # 2. Binary operations: + (concatenation) or % (formatting)
        elif isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Add) and self._has_non_constant(node):
                literals = self._get_binop_literals(node)
                combined = " ".join(literals).lower()
                if "<script" in combined or "javascript:" in combined or "on" in combined:
                    return True, "concatenation inside JavaScript, event handler, or URL context"
                return True, "string concatenation (+)"
            elif isinstance(node.op, ast.Mod):
                return True, "string modulo (%) formatting"

        # 3. Call to .format(...)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            if node.args or node.keywords:
                return True, "str.format() interpolation"

        # 4. Untrusted variable or unverified function call directly passed to sink
        elif isinstance(node, ast.Name) and node.id not in {"self", "cls", "None", "True", "False", "TEMPLATE"}:
            if not self._is_verified_html_escaped(node):
                return True, f"raw or unverified variable '{node.id}'"
        elif isinstance(node, ast.Call):
            if not self._is_verified_html_escaped(node):
                return True, f"unverified function call '{self._get_call_full_name(node)}()'"

        return False, ""

    def _check_xss_template_injection(self, node: ast.Call) -> None:
        """
        SAST-016 (CWE-79): Cross-Site Scripting (XSS) via Unsafe HTML / Template Rendering.
        Detects unescaped variable interpolation inside HTML constructors (HTMLResponse, Markup, mark_safe)
        and template string rendering.
        """
        func = node.func
        is_xss_sink = False
        sink_name = ""

        sink_names = {
            "render_template_string", "Markup", "mark_safe", "SafeString",
            "HTMLResponse", "raw_html"
        }

        if isinstance(func, ast.Name) and func.id in sink_names:
            is_xss_sink = True
            sink_name = func.id
        elif isinstance(func, ast.Attribute) and func.attr in sink_names:
            is_xss_sink = True
            sink_name = func.attr
        elif isinstance(func, ast.Attribute) and func.attr == "render" and isinstance(func.value, ast.Call):
            template_call = func.value
            has_autoescape = False
            for kw in template_call.keywords:
                if kw.arg == "autoescape":
                    if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        has_autoescape = True
                    elif isinstance(kw.value, ast.Call):
                        has_autoescape = True
            if has_autoescape:
                return
            is_xss_sink = True
            sink_name = "Template.render()"
        elif isinstance(func, ast.Name) and func.id == "Response":
            is_html_resp = any(
                (kw.arg in {"mimetype", "media_type", "content_type"} and
                 isinstance(kw.value, ast.Constant) and "html" in str(kw.value.value).lower())
                for kw in node.keywords
            )
            if is_html_resp:
                is_xss_sink = True
                sink_name = "Response(text/html)"

        if not is_xss_sink:
            return

        target_arg: Optional[ast.AST] = None
        if node.args:
            target_arg = node.args[0]
        else:
            for kw in node.keywords:
                if kw.arg in {"content", "html", "template", "body"}:
                    target_arg = kw.value
                    break

        if not target_arg and sink_name == "Template.render()" and node.keywords:
            target_arg = node.keywords[0].value

        if not target_arg:
            return

        is_unsafe, reason = self._is_unsafe_html_expression(target_arg)
        if not is_unsafe:
            return

        snippet = self._get_snippet(node)
        self.findings.append(
            Finding(
                rule_id="SAST-016",
                title=f"Cross-Site Scripting (XSS) via Unsafe HTML / Template Rendering ({sink_name})",
                description=(
                    f"Rendering of dynamic HTML into {sink_name} via {reason} without HTML escaping "
                    "allows attackers to inject malicious JavaScript and execute client-side scripts."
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
