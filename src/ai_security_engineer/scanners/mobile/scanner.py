"""
Mobile application static security scanner inspired by MobSF.
Inspects AndroidManifest.xml, network security configurations, iOS Info.plist, and mobile WebView configurations.
"""

from __future__ import annotations

from pathlib import Path
import plistlib
import re
from typing import Any, Dict, List, Optional, Set, Tuple
import xml.etree.ElementTree as ET

from ai_security_engineer.config import AISecurityEngineerConfig
from ai_security_engineer.core.engine import RuleDefinition
from ai_security_engineer.core.models import Category, Confidence, Finding, Location, Severity
from ai_security_engineer.filesystem.secure_file import safe_open, safe_read_text
from ai_security_engineer.scanners.base import BaseScanner

# Dangerous Android permissions that require runtime authorization and present security/privacy risks
DANGEROUS_PERMISSIONS: Dict[str, str] = {
    "android.permission.READ_SMS": "Allows the application to read SMS messages, exposing 2FA verification codes and private messages.",
    "android.permission.RECEIVE_SMS": "Allows the application to intercept incoming SMS messages and one-time passwords.",
    "android.permission.SEND_SMS": "Allows sending SMS messages without user interaction, risking financial toll fraud.",
    "android.permission.RECEIVE_MMS": "Allows intercepting multimedia messages.",
    "android.permission.RECEIVE_WAP_PUSH": "Allows intercepting WAP push messages.",
    "android.permission.READ_CONTACTS": "Allows the application to read user contacts and address book data.",
    "android.permission.WRITE_CONTACTS": "Allows modifying or corrupting user contact data.",
    "android.permission.GET_ACCOUNTS": "Allows querying device accounts and credentials.",
    "android.permission.ACCESS_FINE_LOCATION": "Allows high-precision GPS tracking of user physical location.",
    "android.permission.ACCESS_COARSE_LOCATION": "Allows coarse network-based location tracking.",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "Allows continuous background tracking of user location without app visibility.",
    "android.permission.RECORD_AUDIO": "Allows recording microphone audio without explicit UI indicator in background.",
    "android.permission.CAMERA": "Allows capturing photos and video streams from device cameras.",
    "android.permission.READ_CALL_LOG": "Allows reading user call history and metadata.",
    "android.permission.WRITE_CALL_LOG": "Allows modifying or deleting call history.",
    "android.permission.CALL_PHONE": "Allows initiating phone calls without user confirmation.",
    "android.permission.PROCESS_OUTGOING_CALLS": "Allows intercepting and redirecting outgoing phone calls.",
    "android.permission.SYSTEM_ALERT_WINDOW": "Allows displaying overlay windows over other applications, enabling tapjacking and UI spoofing attacks.",
    "android.permission.REQUEST_INSTALL_PACKAGES": "Allows requesting installation of arbitrary external APK packages, enabling drive-by malware installation.",
    "android.permission.WRITE_SETTINGS": "Allows modifying system settings and configurations.",
    "android.permission.READ_EXTERNAL_STORAGE": "Allows reading shared external storage where other apps or users store sensitive documents.",
    "android.permission.WRITE_EXTERNAL_STORAGE": "Allows modifying or deleting files on shared external storage.",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "Grants unrestricted broad access to all external shared storage.",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "Allows binding to accessibility services to inspect screen content and keystrokes.",
}

# iOS privacy usage description keys
IOS_PRIVACY_KEYS: Set[str] = {
    "NSCameraUsageDescription",
    "NSMicrophoneUsageDescription",
    "NSLocationWhenInUseUsageDescription",
    "NSLocationAlwaysAndWhenInUseUsageDescription",
    "NSLocationAlwaysUsageDescription",
    "NSContactsUsageDescription",
    "NSPhotoLibraryUsageDescription",
    "NSPhotoLibraryAddUsageDescription",
    "NSFaceIDUsageDescription",
    "NSBluetoothAlwaysUsageDescription",
    "NSCalendarsUsageDescription",
    "NSRemindersUsageDescription",
    "NSSpeechRecognitionUsageDescription",
}


def _find_line_and_snippet(lines: List[str], search_terms: List[str], fallback_line: int = 1) -> Tuple[int, str]:
    """Find line number and snippet matching all search terms (or any fallback term)."""
    for idx, line in enumerate(lines, start=1):
        if all(term.lower() in line.lower() for term in search_terms):
            return idx, line.strip()[:150]
    for idx, line in enumerate(lines, start=1):
        if any(term.lower() in line.lower() for term in search_terms):
            return idx, line.strip()[:150]
    snippet = lines[fallback_line - 1].strip()[:150] if 0 < fallback_line <= len(lines) else ""
    return fallback_line, snippet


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
            findings.extend(self._scan_android_manifest(file_path, rel_path_str, target_root=target_root))

        # 2. Android Network Security Config (MOB-001)
        elif file_name_lower in {"network_security_config.xml", "network-security-config.xml"} or (
            "network_security_config" in file_name_lower and file_name_lower.endswith(".xml")
        ):
            findings.extend(self._scan_android_network_security_config(file_path, rel_path_str, target_root=target_root))

        # 3. iOS Info.plist inspection (MOB-003)
        elif file_name_lower == "info.plist" or file_name_lower.endswith(".plist"):
            findings.extend(self._scan_ios_plist(file_path, rel_path_str, target_root=target_root))

        # 4. Mobile WebView security in code files (MOB-004)
        if file_path.suffix.lower() in {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".kt", ".swift", ".m", ".mm"}:
            findings.extend(self._scan_webview_security(file_path, rel_path_str, target_root=target_root))

        return findings

    def _scan_android_manifest(self, file_path: Path, rel_path_str: str, target_root: Optional[Path] = None) -> List[Finding]:
        findings: List[Finding] = []
        try:
            content = safe_read_text(file_path, trusted_root=target_root)
            lines = content.splitlines()

            # Parse XML safely
            try:
                root = ET.fromstring(content)
            except ET.ParseError:
                root = None

            android_ns = "{http://schemas.android.com/apk/res/android}"

            # MOB-001: Check debuggable, allowBackup, usesCleartextTraffic
            debug_found = False
            backup_found = False
            cleartext_found = False

            for line_idx, line in enumerate(lines, start=1):
                stripped = line.strip()

                # debuggable=true
                if not debug_found and re.search(r'android:debuggable\s*=\s*["\']true["\']', stripped, re.IGNORECASE):
                    debug_found = True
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
                if not backup_found and re.search(r'android:allowBackup\s*=\s*["\']true["\']', stripped, re.IGNORECASE):
                    backup_found = True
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
                if not cleartext_found and re.search(r'android:usesCleartextTraffic\s*=\s*["\']true["\']', stripped, re.IGNORECASE):
                    cleartext_found = True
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

            # In case attributes spanned multiple lines and were not caught by line-by-line regex
            if root is not None:
                app_node = root.find("application")
                if app_node is not None:
                    if not debug_found and app_node.get(f"{android_ns}debuggable", "").lower() == "true":
                        line_idx, snip = _find_line_and_snippet(lines, ["debuggable", "true"])
                        findings.append(
                            Finding(
                                rule_id="MOB-001",
                                title="Android Application Debug Mode Enabled (android:debuggable=true)",
                                description="Enabling debuggable allows external attackers to attach debuggers via ADB and dump process memory.",
                                severity=Severity.HIGH,
                                confidence=Confidence.HIGH,
                                category=Category.MISCONFIG,
                                location=Location(file_path=rel_path_str, line_start=line_idx, snippet=snip),
                                cwe="CWE-215",
                            )
                        )
                    if not backup_found and app_node.get(f"{android_ns}allowBackup", "").lower() == "true":
                        line_idx, snip = _find_line_and_snippet(lines, ["allowBackup", "true"])
                        findings.append(
                            Finding(
                                rule_id="MOB-001",
                                title="Android Unrestricted Backup Enabled (android:allowBackup=true)",
                                description="Enabling allowBackup allows unauthorized extraction of application databases and shared preferences via adb backup.",
                                severity=Severity.MEDIUM,
                                confidence=Confidence.HIGH,
                                category=Category.MISCONFIG,
                                location=Location(file_path=rel_path_str, line_start=line_idx, snippet=snip),
                                cwe="CWE-200",
                            )
                        )
                    if not cleartext_found and app_node.get(f"{android_ns}usesCleartextTraffic", "").lower() == "true":
                        line_idx, snip = _find_line_and_snippet(lines, ["usesCleartextTraffic", "true"])
                        findings.append(
                            Finding(
                                rule_id="MOB-001",
                                title="Cleartext Traffic Permitted in Android Manifest",
                                description="android:usesCleartextTraffic='true' allows the app to communicate over unencrypted HTTP links.",
                                severity=Severity.HIGH,
                                confidence=Confidence.HIGH,
                                category=Category.MISCONFIG,
                                location=Location(file_path=rel_path_str, line_start=line_idx, snippet=snip),
                                cwe="CWE-319",
                            )
                        )

            # MOB-001: Dangerous & Excessive Permissions Analysis
            declared_permissions: List[Tuple[str, int, str]] = []
            if root is not None:
                for perm_elem in root.findall("uses-permission"):
                    p_name = perm_elem.get(f"{android_ns}name") or perm_elem.get("name", "")
                    if p_name:
                        line_idx, snip = _find_line_and_snippet(lines, [p_name])
                        declared_permissions.append((p_name, line_idx, snip))
            else:
                # Fallback regex for permissions if XML parsing failed
                for line_idx, line in enumerate(lines, start=1):
                    m = re.search(r'<uses-permission[^>]+android:name=["\']([^"\']+)["\']', line)
                    if m:
                        declared_permissions.append((m.group(1), line_idx, line.strip()[:150]))

            dangerous_count = 0
            for perm_name, p_line, p_snip in declared_permissions:
                if perm_name in DANGEROUS_PERMISSIONS:
                    dangerous_count += 1
                    perm_short = perm_name.rsplit(".", 1)[-1]
                    is_crit_perm = perm_name in {
                        "android.permission.SYSTEM_ALERT_WINDOW",
                        "android.permission.REQUEST_INSTALL_PACKAGES",
                        "android.permission.SEND_SMS",
                        "android.permission.BIND_ACCESSIBILITY_SERVICE",
                    }
                    findings.append(
                        Finding(
                            rule_id="MOB-001",
                            title=f"Dangerous Android Permission Declared ({perm_short})",
                            description=(
                                f"Application declares high-risk permission '{perm_name}': {DANGEROUS_PERMISSIONS[perm_name]} "
                                "Ensure runtime permission checks and least-privilege principles are strictly observed."
                            ),
                            severity=Severity.HIGH if is_crit_perm else Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            category=Category.MISCONFIG,
                            location=Location(file_path=rel_path_str, line_start=p_line, snippet=p_snip),
                            cwe="CWE-250",
                        )
                    )

            if dangerous_count >= 5:
                findings.append(
                    Finding(
                        rule_id="MOB-001",
                        title=f"Excessive Dangerous Android Permissions Declared ({dangerous_count} permissions)",
                        description=(
                            f"The application requests {dangerous_count} dangerous permissions, violating the principle of least privilege "
                            "and expanding attack surface if any component is compromised."
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        category=Category.MISCONFIG,
                        location=Location(file_path=rel_path_str, line_start=1, snippet=lines[0].strip()[:150] if lines else ""),
                        cwe="CWE-250",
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
                            read_perm = elem.get(f"{android_ns}readPermission", "")
                            write_perm = elem.get(f"{android_ns}writePermission", "")
                            intent_filter = elem.find("intent-filter")
                            has_intent_filter = intent_filter is not None
                            comp_name = elem.get(f"{android_ns}name", tag)

                            # Determine precise line number and snippet for component
                            line_idx, snip = _find_line_and_snippet(lines, [f"<{tag}", comp_name])
                            if line_idx == 1 and f"<{tag}" not in lines[0]:
                                line_idx, snip = _find_line_and_snippet(lines, [comp_name])
                            if snip == "":
                                snip = f"<{tag} android:name='{comp_name}' android:exported='{exported}'>"

                            # Content Provider specific permission analysis
                            if tag == "provider":
                                is_exported = exported.lower() == "true" or (exported == "" and has_intent_filter)
                                if is_exported:
                                    if not permission:
                                        if not read_perm and not write_perm:
                                            findings.append(
                                                Finding(
                                                    rule_id="MOB-002",
                                                    title=f"Exported Android Component Without Permission ({comp_name})",
                                                    description=(
                                                        f"Android <provider> '{comp_name}' is exported without read or write permissions, "
                                                        "allowing external applications to query and modify internal application database records."
                                                    ),
                                                    severity=Severity.HIGH,
                                                    confidence=Confidence.HIGH,
                                                    category=Category.MISCONFIG,
                                                    location=Location(file_path=rel_path_str, line_start=line_idx, snippet=snip),
                                                    cwe="CWE-926",
                                                )
                                            )
                                        elif not read_perm:
                                            findings.append(
                                                Finding(
                                                    rule_id="MOB-002",
                                                    title=f"Exported Android Provider Missing Read Permission ({comp_name})",
                                                    description=f"Android <provider> '{comp_name}' is exported without readPermission, exposing internal data.",
                                                    severity=Severity.HIGH,
                                                    confidence=Confidence.HIGH,
                                                    category=Category.MISCONFIG,
                                                    location=Location(file_path=rel_path_str, line_start=line_idx, snippet=snip),
                                                    cwe="CWE-926",
                                                )
                                            )
                                        elif not write_perm:
                                            findings.append(
                                                Finding(
                                                    rule_id="MOB-002",
                                                    title=f"Exported Android Provider Missing Write Permission ({comp_name})",
                                                    description=f"Android <provider> '{comp_name}' is exported without writePermission, allowing data tampering.",
                                                    severity=Severity.HIGH,
                                                    confidence=Confidence.HIGH,
                                                    category=Category.MISCONFIG,
                                                    location=Location(file_path=rel_path_str, line_start=line_idx, snippet=snip),
                                                    cwe="CWE-926",
                                                )
                                            )
                                continue

                            # Activities, Services, Receivers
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
                                        location=Location(file_path=rel_path_str, line_start=line_idx, snippet=snip),
                                        cwe="CWE-926",
                                    )
                                )

                            # Intent Filters / Deep Link Handling Risk
                            if intent_filter is not None and not permission:
                                action_nodes = intent_filter.findall("action")
                                has_view_action = any(
                                    act.get(f"{android_ns}name", "") == "android.intent.action.VIEW"
                                    for act in action_nodes
                                )
                                data_nodes = intent_filter.findall("data")
                                if has_view_action and data_nodes:
                                    has_custom_scheme = any(
                                        d.get(f"{android_ns}scheme", "") not in {"", "http", "https"}
                                        for d in data_nodes
                                    )
                                    auto_verify = intent_filter.get(f"{android_ns}autoVerify", "").lower() == "true"
                                    if has_custom_scheme or not auto_verify:
                                        findings.append(
                                            Finding(
                                                rule_id="MOB-002",
                                                title=f"Insecure Android Deep Link / Custom URL Scheme Handling ({comp_name})",
                                                description=(
                                                    f"Android <{tag}> '{comp_name}' registers intent filters with unverified deep links "
                                                    "or custom URL schemes without autoVerify='true' or permission guards, risking intent hijacking."
                                                ),
                                                severity=Severity.MEDIUM,
                                                confidence=Confidence.HIGH,
                                                category=Category.MISCONFIG,
                                                location=Location(file_path=rel_path_str, line_start=line_idx, snippet=snip),
                                                cwe="CWE-926",
                                            )
                                        )

            else:
                # Fallback for malformed XML: regex search for exported components
                comp_pattern = re.compile(
                    r'<(activity|service|receiver|provider)\b([^>]*)',
                    re.IGNORECASE,
                )
                for match in comp_pattern.finditer(content):
                    tag_type = match.group(1).lower()
                    attrs = match.group(2)

                    name_m = re.search(r'android:name=["\']([^"\']+)["\']', attrs)
                    comp_name = name_m.group(1) if name_m else tag_type
                    has_exp_true = bool(re.search(r'android:exported=["\']true["\']', attrs, re.IGNORECASE))
                    has_perm = bool(re.search(r'android:(?:permission|readPermission|writePermission)=["\'][^"\']+["\']', attrs))

                    if has_exp_true and not has_perm:
                        line_idx, snip = _find_line_and_snippet(lines, [comp_name, tag_type])
                        findings.append(
                            Finding(
                                rule_id="MOB-002",
                                title=f"Exported Android Component Without Permission ({comp_name})",
                                description=(
                                    f"Android <{tag_type}> '{comp_name}' is exported to other applications without requiring any "
                                    "permission, exposing the component to intent injection or unauthorized execution."
                                ),
                                severity=Severity.HIGH,
                                confidence=Confidence.HIGH,
                                category=Category.MISCONFIG,
                                location=Location(file_path=rel_path_str, line_start=line_idx, snippet=snip),
                                cwe="CWE-926",
                            )
                        )

        except (OSError, PermissionError):
            pass

        return findings

    def _scan_android_network_security_config(self, file_path: Path, rel_path_str: str, target_root: Optional[Path] = None) -> List[Finding]:
        """Scan Android res/xml/network_security_config.xml for cleartext traffic and user certificates."""
        findings: List[Finding] = []
        try:
            content = safe_read_text(file_path, trusted_root=target_root)
            lines = content.splitlines()

            # 1. Cleartext traffic enabled in network security config
            for line_idx, line in enumerate(lines, start=1):
                if re.search(r'cleartextTrafficPermitted\s*=\s*["\']true["\']', line, re.IGNORECASE):
                    findings.append(
                        Finding(
                            rule_id="MOB-001",
                            title="Cleartext Traffic Permitted in Network Security Config",
                            description=(
                                "Network security configuration explicitly enables cleartextTrafficPermitted='true', "
                                "allowing unencrypted HTTP traffic and exposing API data to eavesdropping."
                            ),
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            category=Category.MISCONFIG,
                            location=Location(file_path=rel_path_str, line_start=line_idx, snippet=line.strip()[:150]),
                            cwe="CWE-319",
                        )
                    )

                # 2. Trusting user-installed CA certificates in release base-config
                if re.search(r'<certificates\s+[^>]*src\s*=\s*["\']user["\']', line, re.IGNORECASE):
                    findings.append(
                        Finding(
                            rule_id="MOB-001",
                            title="Network Security Config Trusts User-Installed Certificates",
                            description=(
                                "Network security configuration trusts user-installed certificates (<certificates src='user'/>). "
                                "This allows attackers or proxies to decrypt and intercept all application TLS traffic."
                            ),
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            category=Category.MISCONFIG,
                            location=Location(file_path=rel_path_str, line_start=line_idx, snippet=line.strip()[:150]),
                            cwe="CWE-295",
                        )
                    )
        except (OSError, PermissionError):
            pass

        return findings

    def _scan_ios_plist(self, file_path: Path, rel_path_str: str, target_root: Optional[Path] = None) -> List[Finding]:
        findings: List[Finding] = []
        try:
            content = safe_read_text(file_path, trusted_root=target_root)
            lines = content.splitlines()

            # Attempt structured plist parsing via plistlib
            plist_data: Optional[Dict[str, Any]] = None
            try:
                plist_data = plistlib.loads(content.encode("utf-8"))
            except Exception:
                try:
                    with safe_open(file_path, "rb", trusted_root=target_root) as fp:
                        plist_data = plistlib.load(fp)
                except Exception:
                    plist_data = None

            # MOB-003: App Transport Security (ATS) checks
            ats_found_arbitrary = False
            ats_found_web_content = False
            ats_found_media = False
            ats_found_local = False

            if isinstance(plist_data, dict):
                ats = plist_data.get("NSAppTransportSecurity")
                if isinstance(ats, dict):
                    # Global arbitrary loads
                    if ats.get("NSAllowsArbitraryLoads") is True:
                        ats_found_arbitrary = True
                        line_no, snip = _find_line_and_snippet(lines, ["NSAllowsArbitraryLoads"])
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
                                location=Location(file_path=rel_path_str, line_start=line_no, snippet=snip),
                                cwe="CWE-319",
                            )
                        )

                    # Web content arbitrary loads
                    if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
                        ats_found_web_content = True
                        line_no, snip = _find_line_and_snippet(lines, ["NSAllowsArbitraryLoadsInWebContent"])
                        findings.append(
                            Finding(
                                rule_id="MOB-003",
                                title="iOS ATS Arbitrary Loads Permitted in Web Content (NSAllowsArbitraryLoadsInWebContent)",
                                description=(
                                    "Info.plist sets NSAllowsArbitraryLoadsInWebContent to true, allowing WebViews in the iOS app "
                                    "to load unencrypted HTTP content and exposing web sessions to Man-in-the-Middle tampering."
                                ),
                                severity=Severity.HIGH,
                                confidence=Confidence.HIGH,
                                category=Category.MISCONFIG,
                                location=Location(file_path=rel_path_str, line_start=line_no, snippet=snip),
                                cwe="CWE-319",
                            )
                        )

                    # Media streaming arbitrary loads
                    if ats.get("NSAllowsArbitraryLoadsForMedia") is True:
                        ats_found_media = True
                        line_no, snip = _find_line_and_snippet(lines, ["NSAllowsArbitraryLoadsForMedia"])
                        findings.append(
                            Finding(
                                rule_id="MOB-003",
                                title="iOS ATS Arbitrary Loads Permitted for Media (NSAllowsArbitraryLoadsForMedia)",
                                description="Info.plist allows unencrypted media streaming via NSAllowsArbitraryLoadsForMedia.",
                                severity=Severity.MEDIUM,
                                confidence=Confidence.HIGH,
                                category=Category.MISCONFIG,
                                location=Location(file_path=rel_path_str, line_start=line_no, snippet=snip),
                                cwe="CWE-319",
                            )
                        )

                    # Local networking arbitrary loads
                    if ats.get("NSAllowsLocalNetworking") is True:
                        ats_found_local = True
                        line_no, snip = _find_line_and_snippet(lines, ["NSAllowsLocalNetworking"])
                        findings.append(
                            Finding(
                                rule_id="MOB-003",
                                title="iOS ATS Local Networking Permitted Over HTTP (NSAllowsLocalNetworking)",
                                description="Info.plist permits unencrypted HTTP connections across local network services.",
                                severity=Severity.MEDIUM,
                                confidence=Confidence.HIGH,
                                category=Category.MISCONFIG,
                                location=Location(file_path=rel_path_str, line_start=line_no, snippet=snip),
                                cwe="CWE-319",
                            )
                        )

                    # Domain-specific exceptions
                    exception_domains = ats.get("NSExceptionDomains")
                    if isinstance(exception_domains, dict):
                        for domain, dom_cfg in exception_domains.items():
                            if isinstance(dom_cfg, dict):
                                allows_insecure = (
                                    dom_cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True
                                    or dom_cfg.get("NSThirdPartyExceptionAllowsInsecureHTTPLoads") is True
                                )
                                if allows_insecure:
                                    line_no, snip = _find_line_and_snippet(lines, [domain])
                                    findings.append(
                                        Finding(
                                            rule_id="MOB-003",
                                            title=f"iOS ATS Insecure HTTP Exception Domain Configured ({domain})",
                                            description=(
                                                f"Info.plist explicitly permits unencrypted HTTP connections to '{domain}', "
                                                "exposing domain communications to network eavesdropping."
                                            ),
                                            severity=Severity.HIGH,
                                            confidence=Confidence.HIGH,
                                            category=Category.MISCONFIG,
                                            location=Location(file_path=rel_path_str, line_start=line_no, snippet=snip),
                                            cwe="CWE-319",
                                        )
                                    )

                                min_tls = dom_cfg.get("NSExceptionMinimumTLSVersion")
                                if min_tls in {"TLSv1.0", "TLSv1.1", "1.0", "1.1"}:
                                    line_no, snip = _find_line_and_snippet(lines, [domain, str(min_tls)])
                                    findings.append(
                                        Finding(
                                            rule_id="MOB-003",
                                            title=f"iOS ATS Deprecated Minimum TLS Version ({domain}: {min_tls})",
                                            description=(
                                                f"Info.plist permits deprecated TLS version {min_tls} for '{domain}', "
                                                "vulnerable to cryptographic downgrade attacks."
                                            ),
                                            severity=Severity.HIGH,
                                            confidence=Confidence.HIGH,
                                            category=Category.MISCONFIG,
                                            location=Location(file_path=rel_path_str, line_start=line_no, snippet=snip),
                                            cwe="CWE-326",
                                        )
                                    )

                # Custom URL Schemes (CFBundleURLTypes)
                url_types = plist_data.get("CFBundleURLTypes")
                if isinstance(url_types, list):
                    for entry in url_types:
                        if isinstance(entry, dict):
                            schemes = entry.get("CFBundleURLSchemes")
                            if isinstance(schemes, list):
                                for scheme in schemes:
                                    if scheme and isinstance(scheme, str) and not scheme.lower().startswith(("http", "https")):
                                        line_no, snip = _find_line_and_snippet(lines, [scheme])
                                        findings.append(
                                            Finding(
                                                rule_id="MOB-003",
                                                title=f"Insecure Custom iOS URL Scheme Defined ({scheme})",
                                                description=(
                                                    f"Custom URL scheme '{scheme}' defined in CFBundleURLSchemes can be registered and hijacked "
                                                    "by malicious apps on iOS. Use Universal Links (associated domains) for secure inter-app linking."
                                                ),
                                                severity=Severity.MEDIUM,
                                                confidence=Confidence.MEDIUM,
                                                category=Category.MISCONFIG,
                                                location=Location(file_path=rel_path_str, line_start=line_no, snippet=snip),
                                                cwe="CWE-939",
                                            )
                                        )

                # Privacy Permission Usage Descriptions
                for key in IOS_PRIVACY_KEYS:
                    if key in plist_data:
                        val = str(plist_data[key]).strip()
                        val_lower = val.lower()
                        is_placeholder = (
                            not val
                            or val_lower in {"todo", "test", "string", "description", "app needs access", "sample"}
                            or val_lower.startswith(("todo", "test", "fixme", "placeholder", "xxx"))
                        )
                        if is_placeholder:
                            line_no, snip = _find_line_and_snippet(lines, [key])
                            findings.append(
                                Finding(
                                    rule_id="MOB-003",
                                    title=f"Missing or Inadequate iOS Privacy Permission Usage Description ({key})",
                                    description=(
                                        f"Info.plist defines a blank or generic placeholder description for '{key}', which violates "
                                        "Apple guidelines and fails to adequately inform users of private data collection."
                                    ),
                                    severity=Severity.LOW,
                                    confidence=Confidence.HIGH,
                                    category=Category.MISCONFIG,
                                    location=Location(file_path=rel_path_str, line_start=line_no, snippet=snip),
                                    cwe="CWE-200",
                                )
                            )

            # Fallback regex scanning if plistlib failed or missed plain text patterns
            if not ats_found_arbitrary:
                has_arbitrary_loads = re.search(r"<key>\s*NSAllowsArbitraryLoads\s*</key>\s*<true\s*/>", content, re.IGNORECASE)
                if not has_arbitrary_loads:
                    for idx in range(len(lines) - 1):
                        if "NSAllowsArbitraryLoads" in lines[idx] and "<true/>" in lines[idx + 1]:
                            has_arbitrary_loads = True
                            break

                if has_arbitrary_loads:
                    line_no, snippet = _find_line_and_snippet(lines, ["NSAllowsArbitraryLoads"])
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

            if not ats_found_web_content:
                has_web_loads = re.search(r"<key>\s*NSAllowsArbitraryLoadsInWebContent\s*</key>\s*<true\s*/>", content, re.IGNORECASE)
                if not has_web_loads:
                    for idx in range(len(lines) - 1):
                        if "NSAllowsArbitraryLoadsInWebContent" in lines[idx] and "<true/>" in lines[idx + 1]:
                            has_web_loads = True
                            break
                if has_web_loads:
                    line_no, snippet = _find_line_and_snippet(lines, ["NSAllowsArbitraryLoadsInWebContent"])
                    findings.append(
                        Finding(
                            rule_id="MOB-003",
                            title="iOS ATS Arbitrary Loads Permitted in Web Content (NSAllowsArbitraryLoadsInWebContent)",
                            description=(
                                "Info.plist sets NSAllowsArbitraryLoadsInWebContent to true, allowing WebViews in the iOS app "
                                "to load unencrypted HTTP content and exposing web sessions to Man-in-the-Middle tampering."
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

    def _scan_webview_security(self, file_path: Path, rel_path_str: str, target_root: Optional[Path] = None) -> List[Finding]:
        findings: List[Finding] = []
        try:
            content = safe_read_text(file_path, trusted_root=target_root)
            lines = content.splitlines()

            has_ssl_error_context = bool(
                re.search(r"(?:onReceivedSslError|SslErrorHandler|SslError)", content, re.IGNORECASE)
            )

            # Insecure pattern specifications: (regex, title, description, severity, cwe)
            insecure_webview_patterns: List[Tuple[re.Pattern, str, str, Severity, str]] = [
                (
                    re.compile(r"\bsetAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)", re.IGNORECASE),
                    "WebView Universal Access from File URLs Enabled",
                    "Allowing universal access from file URLs allows local file-based HTML to execute cross-origin requests and read arbitrary files.",
                    Severity.HIGH,
                    "CWE-749",
                ),
                (
                    re.compile(r"\bsetAllowFileAccessFromFileURLs\s*\(\s*true\s*\)", re.IGNORECASE),
                    "WebView File Access from File URLs Enabled",
                    "Permits file URLs loaded in WebView to read other local storage files.",
                    Severity.HIGH,
                    "CWE-749",
                ),
                (
                    re.compile(r"\bsetAllowFileAccess\b\s*\(\s*true\s*\)", re.IGNORECASE),
                    "WebView File System Access Enabled",
                    "Enabling file access allows WebViews to access internal app storage via file:// URIs.",
                    Severity.HIGH,
                    "CWE-749",
                ),
                (
                    re.compile(r"\bsetJavaScriptEnabled\b\s*\(\s*true\s*\)|\bpreferences\.javaScriptEnabled\s*=\s*true\b", re.IGNORECASE),
                    "WebView JavaScript Execution Enabled",
                    "Enabling JavaScript in WebViews allows execution of untrusted scripts, DOM-based XSS, and potential bridge exploitation.",
                    Severity.MEDIUM,
                    "CWE-79",
                ),
                (
                    re.compile(r"\baddJavascriptInterface\b\s*\(", re.IGNORECASE),
                    "Insecure WebView JavaScript Interface Binding (addJavascriptInterface)",
                    "Binding native Java/Kotlin objects to JavaScript via addJavascriptInterface exposes native methods to scripts running in the WebView, enabling privilege escalation and arbitrary code execution.",
                    Severity.HIGH,
                    "CWE-749",
                ),
                (
                    re.compile(r"\bsetMixedContentMode\b\s*\(\s*(?:WebSettings\.)?(?:MIXED_CONTENT_ALWAYS_ALLOW|MIXED_CONTENT_COMPATIBILITY_MODE|\b0\b|\b2\b)", re.IGNORECASE),
                    "Insecure WebView Mixed Content Mode Permitted",
                    "Allowing mixed content allows HTTPS pages in WebView to load unencrypted HTTP assets, exposing the session to active network tampering.",
                    Severity.HIGH,
                    "CWE-319",
                ),
                (
                    re.compile(r"\b(?:WebView\.)?setWebContentsDebuggingEnabled\b\s*\(\s*true\s*\)", re.IGNORECASE),
                    "WebView Remote Content Debugging Enabled in Production",
                    "Enabling WebView remote debugging (setWebContentsDebuggingEnabled set to true) allows external attackers to attach Chrome DevTools to the WebView and execute arbitrary JavaScript or extract cookies and session storage.",
                    Severity.HIGH,
                    "CWE-215",
                ),
            ]

            ssl_proceed_pattern = re.compile(r"\bhandler\.proceed\s*\(\s*\)", re.IGNORECASE)

            for line_idx, line in enumerate(lines, start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("//", "#", "/*", "*")):
                    continue

                # 1. Standard insecure WebView configuration patterns
                for pattern, title, desc, severity, cwe in insecure_webview_patterns:
                    if pattern.search(line):
                        findings.append(
                            Finding(
                                rule_id="MOB-004",
                                title=title,
                                description=desc,
                                severity=severity,
                                confidence=Confidence.HIGH,
                                category=Category.SAST,
                                location=Location(file_path=rel_path_str, line_start=line_idx, snippet=stripped[:150]),
                                cwe=cwe,
                            )
                        )

                # 2. SSL/TLS error validation bypass: handler.proceed() in onReceivedSslError
                if has_ssl_error_context and ssl_proceed_pattern.search(line):
                    findings.append(
                        Finding(
                            rule_id="MOB-004",
                            title="Insecure SSL/TLS Certificate Validation Bypass in WebView (handler.proceed)",
                            description=(
                                "Calling proceed() on the SslErrorHandler inside onReceivedSslError ignores all SSL/TLS certificate validation errors, "
                                "exposing all HTTPS communications to Man-in-the-Middle (MITM) attacks."
                            ),
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            category=Category.SAST,
                            location=Location(file_path=rel_path_str, line_start=line_idx, snippet=stripped[:150]),
                            cwe="CWE-295",
                        )
                    )

        except (OSError, PermissionError):
            pass

        return findings
