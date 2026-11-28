"""
Mobile application static security scanner inspired by MobSF.
Inspects AndroidManifest.xml, iOS Info.plist, and mobile WebView configurations.
"""

from __future__ import annotations

from pathlib import Path
import re
from typing import List, Optional
import xml.etree.ElementTree as ET

from ai_security_engineer.config import AISecurityEngineerConfig
from ai_security_engineer.core.engine import RuleDefinition
from ai_security_engineer.core.models import Category, Confidence, Finding, Location, Severity
from ai_security_engineer.scanners.base import BaseScanner


class MobileScanner(BaseScanner):
    """
    Scans mobile configuration manifests (AndroidManifest.xml, Info.plist) and WebView security.
    """

    @property
    def name(self) -> str:
        return "Mobile Security Scanner"

    @property
    def category(self) -> Category:
        return Category.MISCONFIG

    def get_rules(self) -> List[RuleDefinition]:
        return [
            RuleDefinition(
                rule_id="MOB-001",
                category=Category.MISCONFIG,
                severity=Severity.HIGH,
                title="Insecure Android Manifest Configuration (Debuggable/Backup/Cleartext)",
                description="AndroidManifest.xml enables debug mode, unrestricted backups, or cleartext HTTP traffic.",
                cwe="CWE-215",
            ),
            RuleDefinition(
                rule_id="MOB-002",
                category=Category.MISCONFIG,
                severity=Severity.HIGH,
                title="Exported Android Component Lacking Permission Verification",
                description="Android activities, services, or receivers exported to external apps without permission guards.",
                cwe="CWE-926",
            ),
            RuleDefinition(
                rule_id="MOB-003",
                category=Category.MISCONFIG,
                severity=Severity.HIGH,
                title="Insecure iOS App Transport Security (ATS) Bypass",
                description="iOS Info.plist sets NSAllowsArbitraryLoads to true, bypassing encrypted HTTPS requirements.",
                cwe="CWE-319",
            ),
            RuleDefinition(
                rule_id="MOB-004",
                category=Category.SAST,
                severity=Severity.HIGH,
                title="Insecure Mobile WebView File Access / Scripting Permissions",
                description="Mobile WebView configured with universal file access or insecure file URL loading.",
                cwe="CWE-749",
            ),
        ]

    def scan_file(self, file_path: Path, target_root: Path) -> List[Finding]:
        findings: List[Finding] = []

        try:
            rel_path = file_path.relative_to(target_root)
        except ValueError:
            rel_path = file_path

        rel_path_str = str(rel_path).replace("\\", "/")
        file_name_lower = file_path.name.lower()

        # 1. AndroidManifest.xml inspection (MOB-001, MOB-002)
        if file_name_lower == "androidmanifest.xml":
            findings.extend(self._scan_android_manifest(file_path, rel_path_str))

        # 2. iOS Info.plist inspection (MOB-003)
        elif file_name_lower == "info.plist" or file_name_lower.endswith(".plist"):
            findings.extend(self._scan_ios_plist(file_path, rel_path_str))

        # 3. Mobile WebView security in code files (MOB-004)
        if file_path.suffix.lower() in {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".kt", ".swift"}:
            findings.extend(self._scan_webview_security(file_path, rel_path_str))

        return findings

    def _scan_android_manifest(self, file_path: Path, rel_path_str: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
            lines = content.splitlines()

            # Parse XML safely
            try:
                root = ET.fromstring(content)
            except ET.ParseError:
                root = None

            android_ns = "{http://schemas.android.com/apk/res/android}"

            # MOB-001: Check debuggable, allowBackup, usesCleartextTraffic
            for line_idx, line in enumerate(lines, start=1):
                stripped = line.strip()

                # debuggable=true
                if re.search(r'android:debuggable\s*=\s*["\']true["\']', stripped, re.IGNORECASE):
                    findings.append(
                        Finding(
                            rule_id="MOB-001",
                            title="Android Application Debug Mode Enabled (android:debuggable=true)",
                            description="Enabling debuggable allows external attackers to attach debuggers via ADB and dump process memory.",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            category=Category.MISCONFIG,
                            location=Location(file_path=rel_path_str, line_start=line_idx, snippet=stripped[:150]),
                            cwe="CWE-215",
                        )
                    )

                # allowBackup=true
                if re.search(r'android:allowBackup\s*=\s*["\']true["\']', stripped, re.IGNORECASE):
                    findings.append(
                        Finding(
                            rule_id="MOB-001",
                            title="Android Unrestricted Backup Enabled (android:allowBackup=true)",
                            description="Enabling allowBackup allows unauthorized extraction of application databases and shared preferences via adb backup.",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            category=Category.MISCONFIG,
                            location=Location(file_path=rel_path_str, line_start=line_idx, snippet=stripped[:150]),
                            cwe="CWE-200",
                        )
                    )

                # usesCleartextTraffic=true
                if re.search(r'android:usesCleartextTraffic\s*=\s*["\']true["\']', stripped, re.IGNORECASE):
                    findings.append(
                        Finding(
                            rule_id="MOB-001",
                            title="Cleartext Traffic Permitted in Android Manifest",
                            description="android:usesCleartextTraffic='true' allows the app to communicate over unencrypted HTTP links.",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            category=Category.MISCONFIG,
                            location=Location(file_path=rel_path_str, line_start=line_idx, snippet=stripped[:150]),
                            cwe="CWE-319",
                        )
                    )

            # MOB-002: Exported components without permission
            if root is not None:
                app_node = root.find("application")
                if app_node is not None:
                    component_tags = ["activity", "service", "receiver", "provider"]
                    for tag in component_tags:
                        for elem in app_node.findall(tag):
                            exported = elem.get(f"{android_ns}exported", "")
                            permission = elem.get(f"{android_ns}permission", "")
                            has_intent_filter = elem.find("intent-filter") is not None
                            comp_name = elem.get(f"{android_ns}name", tag)

                            # Explicitly exported=true without permission, or implicit export via intent-filter without permission
                            if (exported.lower() == "true" or (exported == "" and has_intent_filter)) and not permission:
                                findings.append(
                                    Finding(
                                        rule_id="MOB-002",
                                        title=f"Exported Android Component Without Permission ({comp_name})",
                                        description=(
                                            f"Android <{tag}> '{comp_name}' is exported to other applications without requiring any "
                                            "permission, exposing the component to intent injection or unauthorized execution."
                                        ),
                                        severity=Severity.HIGH,
                                        confidence=Confidence.HIGH,
                                        category=Category.MISCONFIG,
                                        location=Location(file_path=rel_path_str, line_start=1, snippet=f"<{tag} android:name='{comp_name}' android:exported='{exported}'>"),
                                        cwe="CWE-926",
                                    )
                                )

        except (OSError, PermissionError):
            pass

        return findings

    def _scan_ios_plist(self, file_path: Path, rel_path_str: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
            lines = content.splitlines()

            # MOB-003: NSAllowsArbitraryLoads in Info.plist
            has_arbitrary_loads = re.search(r"<key>\s*NSAllowsArbitraryLoads\s*</key>\s*<true\s*/>", content, re.IGNORECASE)
            if not has_arbitrary_loads:
                # check across neighboring lines
                for idx in range(len(lines) - 1):
                    if "NSAllowsArbitraryLoads" in lines[idx] and "<true/>" in lines[idx + 1]:
                        has_arbitrary_loads = True
                        break

            if has_arbitrary_loads:
                line_no = 1
                snippet = "NSAllowsArbitraryLoads: true"
                for idx, line in enumerate(lines, start=1):
                    if "NSAllowsArbitraryLoads" in line:
                        line_no = idx
                        snippet = line.strip()
                        break

                findings.append(
                    Finding(
                        rule_id="MOB-003",
                        title="iOS App Transport Security (ATS) Insecure Bypass",
                        description=(
                            "Info.plist sets NSAllowsArbitraryLoads to true, completely disabling iOS App Transport Security "
                            "and permitting unencrypted HTTP connections across the entire mobile application."
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        category=Category.MISCONFIG,
                        location=Location(file_path=rel_path_str, line_start=line_no, snippet=snippet),
                        cwe="CWE-319",
                    )
                )

        except (OSError, PermissionError):
            pass

        return findings

    def _scan_webview_security(self, file_path: Path, rel_path_str: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
            insecure_webview_patterns = [
                (
                    re.compile(r"setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)", re.IGNORECASE),
                    "WebView Universal Access from File URLs Enabled",
                    "Allowing universal access from file URLs allows local file-based HTML to execute cross-origin requests and read arbitrary files.",
                ),
                (
                    re.compile(r"setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)", re.IGNORECASE),
                    "WebView File Access from File URLs Enabled",
                    "Permits file URLs loaded in WebView to read other local storage files.",
                ),
                (
                    re.compile(r"setAllowFileAccess\s*\(\s*true\s*\)", re.IGNORECASE),
                    "WebView File System Access Enabled",
                    "Enabling file access allows WebViews to access internal app storage via file:// URIs.",
                ),
            ]

            for line_idx, line in enumerate(content.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("//", "#", "/*", "*")):
                    continue

                for pattern, title, desc in insecure_webview_patterns:
                    if pattern.search(line):
                        findings.append(
                            Finding(
                                rule_id="MOB-004",
                                title=title,
                                description=desc,
                                severity=Severity.HIGH,
                                confidence=Confidence.HIGH,
                                category=Category.SAST,
                                location=Location(file_path=rel_path_str, line_start=line_idx, snippet=stripped[:150]),
                                cwe="CWE-749",
                            )
                        )
        except (OSError, PermissionError):
            pass

        return findings
