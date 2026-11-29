"""
Comprehensive unit and regression tests for Mobile Security Scanner (MOB-001 through MOB-004).
Tests AndroidManifest.xml, network security configs, iOS Info.plist, and WebView configurations.
"""

from pathlib import Path
import plistlib
import pytest

from ai_security_engineer.core.models import Category, Confidence, Severity
from ai_security_engineer.scanners.mobile.scanner import MobileScanner


@pytest.fixture
def scanner() -> MobileScanner:
    return MobileScanner()


# ==============================================================================
# MOB-001: Android Manifest Insecure Configurations & Permissions
# ==============================================================================


def test_mob_001_insecure_flags_detected(tmp_path: Path, scanner: MobileScanner):
    """Verify debuggable, allowBackup, and usesCleartextTraffic are flagged."""
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.app">\n'
        '  <application\n'
        '      android:debuggable="true"\n'
        '      android:allowBackup="true"\n'
        '      android:usesCleartextTraffic="true">\n'
        '  </application>\n'
        '</manifest>\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(manifest, tmp_path)
    mob_001 = [f for f in findings if f.rule_id == "MOB-001"]

    assert len(mob_001) == 3
    debug_f = next(f for f in mob_001 if "debug" in f.title.lower())
    assert debug_f.severity == Severity.HIGH
    assert debug_f.cwe == "CWE-215"

    backup_f = next(f for f in mob_001 if "backup" in f.title.lower())
    assert backup_f.severity == Severity.MEDIUM
    assert backup_f.cwe == "CWE-200"

    clear_f = next(f for f in mob_001 if "cleartext" in f.title.lower())
    assert clear_f.severity == Severity.HIGH
    assert clear_f.cwe == "CWE-319"


def test_mob_001_safe_manifest_flags_not_flagged(tmp_path: Path, scanner: MobileScanner):
    """Verify explicitly false or secure flags produce no MOB-001 findings."""
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.app">\n'
        '  <application\n'
        '      android:debuggable="false"\n'
        '      android:allowBackup="false"\n'
        '      android:usesCleartextTraffic="false">\n'
        '  </application>\n'
        '</manifest>\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(manifest, tmp_path)
    mob_001 = [f for f in findings if f.rule_id == "MOB-001"]
    assert len(mob_001) == 0


def test_mob_001_dangerous_permissions_detected(tmp_path: Path, scanner: MobileScanner):
    """Verify dangerous permissions (SMS, fine location, camera, overlay) are flagged."""
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.app">\n'
        '  <uses-permission android:name="android.permission.INTERNET" />\n'
        '  <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />\n'
        '  <uses-permission android:name="android.permission.SEND_SMS" />\n'
        '  <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />\n'
        '  <uses-permission android:name="android.permission.CAMERA" />\n'
        '  <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW" />\n'
        '  <application android:allowBackup="false" android:debuggable="false">\n'
        '  </application>\n'
        '</manifest>\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(manifest, tmp_path)
    mob_001 = [f for f in findings if f.rule_id == "MOB-001"]

    # 4 dangerous permissions flagged (INTERNET and ACCESS_NETWORK_STATE are normal/safe)
    assert len(mob_001) == 4
    titles = [f.title for f in mob_001]
    assert any("SEND_SMS" in t for t in titles)
    assert any("ACCESS_FINE_LOCATION" in t for t in titles)
    assert any("CAMERA" in t for t in titles)
    assert any("SYSTEM_ALERT_WINDOW" in t for t in titles)

    overlay_f = next(f for f in mob_001 if "SYSTEM_ALERT_WINDOW" in f.title)
    assert overlay_f.severity == Severity.HIGH
    assert overlay_f.cwe == "CWE-250"


def test_mob_001_excessive_permissions_warning(tmp_path: Path, scanner: MobileScanner):
    """Verify requesting 5 or more dangerous permissions triggers an excessive permissions finding."""
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.app">\n'
        '  <uses-permission android:name="android.permission.SEND_SMS" />\n'
        '  <uses-permission android:name="android.permission.READ_SMS" />\n'
        '  <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />\n'
        '  <uses-permission android:name="android.permission.CAMERA" />\n'
        '  <uses-permission android:name="android.permission.RECORD_AUDIO" />\n'
        '  <application android:allowBackup="false">\n'
        '  </application>\n'
        '</manifest>\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(manifest, tmp_path)
    mob_001 = [f for f in findings if f.rule_id == "MOB-001"]

    # 5 dangerous permissions + 1 excessive permissions finding = 6 findings
    assert len(mob_001) == 6
    excessive_f = next(f for f in mob_001 if "Excessive" in f.title)
    assert "5 permissions" in excessive_f.title
    assert excessive_f.severity == Severity.HIGH


def test_mob_001_network_security_config_cleartext_and_user_certs(tmp_path: Path, scanner: MobileScanner):
    """Verify network_security_config.xml cleartext and user certificates are flagged under MOB-001."""
    config_file = tmp_path / "network_security_config.xml"
    config_file.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<network-security-config>\n'
        '    <base-config cleartextTrafficPermitted="true">\n'
        '        <trust-anchors>\n'
        '            <certificates src="system" />\n'
        '            <certificates src="user" />\n'
        '        </trust-anchors>\n'
        '    </base-config>\n'
        '</network-security-config>\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(config_file, tmp_path)
    mob_001 = [f for f in findings if f.rule_id == "MOB-001"]
    assert len(mob_001) == 2
    assert any("cleartext" in f.title.lower() for f in mob_001)
    assert any("user-installed" in f.title.lower() for f in mob_001)


def test_mob_001_safe_network_security_config(tmp_path: Path, scanner: MobileScanner):
    """Verify compliant network security config is not flagged."""
    config_file = tmp_path / "network_security_config.xml"
    config_file.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<network-security-config>\n'
        '    <base-config cleartextTrafficPermitted="false">\n'
        '        <trust-anchors>\n'
        '            <certificates src="system" />\n'
        '        </trust-anchors>\n'
        '    </base-config>\n'
        '</network-security-config>\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(config_file, tmp_path)
    assert len(findings) == 0


# ==============================================================================
# MOB-002: Exported Android Components
# ==============================================================================


def test_mob_002_exported_activities_and_services(tmp_path: Path, scanner: MobileScanner):
    """Verify explicitly exported activities, services, and receivers are detected."""
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.app">\n'
        '  <application>\n'
        '    <activity android:name=".AdminPortalActivity" android:exported="true" />\n'
        '    <service android:name=".SyncService" android:exported="true" />\n'
        '    <receiver android:name=".PushReceiver" android:exported="true" />\n'
        '    <activity android:name=".InternalActivity" android:exported="false" />\n'
        '  </application>\n'
        '</manifest>\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(manifest, tmp_path)
    mob_002 = [f for f in findings if f.rule_id == "MOB-002"]

    assert len(mob_002) == 3
    names = [f.title for f in mob_002]
    assert any("AdminPortalActivity" in n for n in names)
    assert any("SyncService" in n for n in names)
    assert any("PushReceiver" in n for n in names)
    assert not any("InternalActivity" in n for n in names)


def test_mob_002_implicit_export_via_intent_filter(tmp_path: Path, scanner: MobileScanner):
    """Verify components with intent-filter lacking android:exported are treated as implicitly exported."""
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.app">\n'
        '  <application>\n'
        '    <receiver android:name=".AlarmReceiver">\n'
        '      <intent-filter>\n'
        '        <action android:name="com.app.action.WAKE" />\n'
        '      </intent-filter>\n'
        '    </receiver>\n'
        '  </application>\n'
        '</manifest>\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(manifest, tmp_path)
    mob_002 = [f for f in findings if f.rule_id == "MOB-002"]
    assert len(mob_002) == 1
    assert "AlarmReceiver" in mob_002[0].title


def test_mob_002_permission_guarded_component_safe(tmp_path: Path, scanner: MobileScanner):
    """Verify exported component guarded by android:permission is not flagged."""
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.app">\n'
        '  <application>\n'
        '    <activity\n'
        '        android:name=".ProtectedActivity"\n'
        '        android:exported="true"\n'
        '        android:permission="com.app.permission.ADMIN_ACCESS" />\n'
        '  </application>\n'
        '</manifest>\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(manifest, tmp_path)
    mob_002 = [f for f in findings if f.rule_id == "MOB-002"]
    assert len(mob_002) == 0


def test_mob_002_content_provider_permissions(tmp_path: Path, scanner: MobileScanner):
    """Verify exported Content Providers require read and write permissions."""
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.app">\n'
        '  <application>\n'
        '    <provider android:name=".UnprotectedProvider" android:exported="true" />\n'
        '    <provider android:name=".ReadOnlyProvider" android:exported="true" android:readPermission="com.app.READ" />\n'
        '    <provider android:name=".FullyGuardedProvider" android:exported="true" android:permission="com.app.GUARD" />\n'
        '  </application>\n'
        '</manifest>\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(manifest, tmp_path)
    mob_002 = [f for f in findings if f.rule_id == "MOB-002"]

    assert len(mob_002) == 2
    assert any("UnprotectedProvider" in f.title for f in mob_002)
    assert any("ReadOnlyProvider" in f.title for f in mob_002)
    assert not any("FullyGuardedProvider" in f.title for f in mob_002)


def test_mob_002_custom_scheme_deep_link_handling(tmp_path: Path, scanner: MobileScanner):
    """Verify custom scheme deep links without autoVerify are flagged."""
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.app">\n'
        '  <application>\n'
        '    <activity android:name=".OAuthCallbackActivity" android:exported="true">\n'
        '      <intent-filter>\n'
        '        <action android:name="android.intent.action.VIEW" />\n'
        '        <category android:name="android.intent.category.DEFAULT" />\n'
        '        <category android:name="android.intent.category.BROWSABLE" />\n'
        '        <data android:scheme="myapp" android:host="oauth" />\n'
        '      </intent-filter>\n'
        '    </activity>\n'
        '  </application>\n'
        '</manifest>\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(manifest, tmp_path)
    mob_002 = [f for f in findings if f.rule_id == "MOB-002"]
    # 1 finding for exported component without permission + 1 finding for custom deep link scheme
    assert len(mob_002) == 2
    assert any("Deep Link" in f.title for f in mob_002)


def test_mob_002_malformed_xml_fallback(tmp_path: Path, scanner: MobileScanner):
    """Verify scanner handles malformed XML and still detects exported components."""
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest package="com.app">\n'
        '  <application>\n'
        '    <activity android:name=".UnclosedTagActivity" android:exported="true">\n'
        '    <!-- malformed syntax: unclosed application and manifest tags -->\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(manifest, tmp_path)
    mob_002 = [f for f in findings if f.rule_id == "MOB-002"]
    assert len(mob_002) == 1
    assert "UnclosedTagActivity" in mob_002[0].title


# ==============================================================================
# MOB-003: iOS App Transport Security & Info.plist
# ==============================================================================


def test_mob_003_ats_global_and_webcontent_bypass(tmp_path: Path, scanner: MobileScanner):
    """Verify NSAllowsArbitraryLoads and NSAllowsArbitraryLoadsInWebContent are flagged."""
    plist = tmp_path / "Info.plist"
    plist_dict = {
        "CFBundleIdentifier": "com.example.app",
        "NSAppTransportSecurity": {
            "NSAllowsArbitraryLoads": True,
            "NSAllowsArbitraryLoadsInWebContent": True,
        },
    }
    with open(plist, "wb") as fp:
        plistlib.dump(plist_dict, fp)

    findings = scanner.scan_file(plist, tmp_path)
    mob_003 = [f for f in findings if f.rule_id == "MOB-003"]

    assert len(mob_003) == 2
    assert any("App Transport Security (ATS) Insecure Bypass" in f.title for f in mob_003)
    assert any("NSAllowsArbitraryLoadsInWebContent" in f.title for f in mob_003)


def test_mob_003_ats_domain_exceptions_and_outdated_tls(tmp_path: Path, scanner: MobileScanner):
    """Verify domain-specific HTTP exemptions and deprecated TLS versions are flagged."""
    plist = tmp_path / "Info.plist"
    plist_dict = {
        "CFBundleIdentifier": "com.example.app",
        "NSAppTransportSecurity": {
            "NSAllowsArbitraryLoads": False,
            "NSExceptionDomains": {
                "insecure.api.com": {
                    "NSExceptionAllowsInsecureHTTPLoads": True,
                },
                "legacy.backend.com": {
                    "NSExceptionMinimumTLSVersion": "TLSv1.0",
                },
            },
        },
    }
    with open(plist, "wb") as fp:
        plistlib.dump(plist_dict, fp)

    findings = scanner.scan_file(plist, tmp_path)
    mob_003 = [f for f in findings if f.rule_id == "MOB-003"]

    assert len(mob_003) == 2
    assert any("insecure.api.com" in f.title for f in mob_003)
    assert any("legacy.backend.com" in f.title and "TLSv1.0" in f.title for f in mob_003)


def test_mob_003_custom_url_scheme_hijacking_risk(tmp_path: Path, scanner: MobileScanner):
    """Verify custom URL schemes in CFBundleURLTypes are identified."""
    plist = tmp_path / "Info.plist"
    plist_dict = {
        "CFBundleIdentifier": "com.example.app",
        "CFBundleURLTypes": [
            {
                "CFBundleURLName": "com.example.oauth",
                "CFBundleURLSchemes": ["myapp-oauth", "customprotocol"],
            }
        ],
    }
    with open(plist, "wb") as fp:
        plistlib.dump(plist_dict, fp)

    findings = scanner.scan_file(plist, tmp_path)
    mob_003 = [f for f in findings if f.rule_id == "MOB-003"]

    assert len(mob_003) == 2
    schemes = [f.title for f in mob_003]
    assert any("myapp-oauth" in s for s in schemes)
    assert any("customprotocol" in s for s in schemes)


def test_mob_003_placeholder_privacy_usage_description(tmp_path: Path, scanner: MobileScanner):
    """Verify empty or placeholder privacy permission usage descriptions are flagged."""
    plist = tmp_path / "Info.plist"
    plist_dict = {
        "CFBundleIdentifier": "com.example.app",
        "NSCameraUsageDescription": "TODO: add camera permission explanation",
        "NSLocationWhenInUseUsageDescription": "",
        "NSMicrophoneUsageDescription": "We need your microphone to record audio notes.",
    }
    with open(plist, "wb") as fp:
        plistlib.dump(plist_dict, fp)

    findings = scanner.scan_file(plist, tmp_path)
    mob_003 = [f for f in findings if f.rule_id == "MOB-003"]

    assert len(mob_003) == 2
    assert any("NSCameraUsageDescription" in f.title for f in mob_003)
    assert any("NSLocationWhenInUseUsageDescription" in f.title for f in mob_003)
    assert not any("NSMicrophoneUsageDescription" in f.title for f in mob_003)


# ==============================================================================
# MOB-004: WebView Security (Android, iOS, React Native, Hybrid)
# ==============================================================================


def test_mob_004_all_file_access_permissions_detected(tmp_path: Path, scanner: MobileScanner):
    """Verify all 3 file access permissions are detected on separate lines."""
    java_file = tmp_path / "WebActivity.java"
    java_file.write_text(
        "public class WebActivity {\n"
        "    void setup(WebView webView) {\n"
        "        WebSettings settings = webView.getSettings();\n"
        "        settings.setAllowUniversalAccessFromFileURLs(true);\n"
        "        settings.setAllowFileAccessFromFileURLs(true);\n"
        "        settings.setAllowFileAccess(true);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    findings = scanner.scan_file(java_file, tmp_path)
    mob_004 = [f for f in findings if f.rule_id == "MOB-004"]
    assert len(mob_004) == 3
    assert any("Universal Access" in f.title for f in mob_004)
    assert any("File Access from File URLs" in f.title for f in mob_004)
    assert any("File System Access Enabled" in f.title for f in mob_004)


def test_mob_004_safe_file_access_settings_not_flagged(tmp_path: Path, scanner: MobileScanner):
    """Verify safe false settings produce no findings."""
    java_file = tmp_path / "WebActivity.java"
    java_file.write_text(
        "public class WebActivity {\n"
        "    void setup(WebView webView) {\n"
        "        WebSettings settings = webView.getSettings();\n"
        "        settings.setAllowUniversalAccessFromFileURLs(false);\n"
        "        settings.setAllowFileAccessFromFileURLs(false);\n"
        "        settings.setAllowFileAccess(false);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    findings = scanner.scan_file(java_file, tmp_path)
    assert len(findings) == 0


def test_mob_004_javascript_enabled_and_bridge_interface(tmp_path: Path, scanner: MobileScanner):
    """Verify setJavaScriptEnabled(true) and addJavascriptInterface are flagged."""
    kt_file = tmp_path / "WebFragment.kt"
    kt_file.write_text(
        "class WebFragment : Fragment() {\n"
        "    fun initWeb(webView: WebView) {\n"
        "        webView.settings.setJavaScriptEnabled(true)\n"
        "        webView.addJavascriptInterface(BridgeObject(), \"NativeBridge\")\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    findings = scanner.scan_file(kt_file, tmp_path)
    mob_004 = [f for f in findings if f.rule_id == "MOB-004"]
    assert len(mob_004) == 2
    assert any("JavaScript Execution" in f.title for f in mob_004)
    assert any("addJavascriptInterface" in f.title for f in mob_004)


def test_mob_004_ssl_error_bypass_handler_proceed(tmp_path: Path, scanner: MobileScanner):
    """Verify calling handler.proceed() in onReceivedSslError is flagged with CRITICAL severity."""
    java_file = tmp_path / "InsecureClient.java"
    java_file.write_text(
        "public class InsecureClient extends WebViewClient {\n"
        "    @Override\n"
        "    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {\n"
        "        // Dangerous: Ignores all certificate validation errors\n"
        "        handler.proceed();\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    findings = scanner.scan_file(java_file, tmp_path)
    mob_004 = [f for f in findings if f.rule_id == "MOB-004"]
    assert len(mob_004) == 1
    assert "handler.proceed" in mob_004[0].title
    assert mob_004[0].severity == Severity.CRITICAL
    assert mob_004[0].cwe == "CWE-295"


def test_mob_004_safe_ssl_error_handler_cancel(tmp_path: Path, scanner: MobileScanner):
    """Verify calling handler.cancel() in onReceivedSslError is safe and not flagged."""
    java_file = tmp_path / "SecureClient.java"
    java_file.write_text(
        "public class SecureClient extends WebViewClient {\n"
        "    @Override\n"
        "    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {\n"
        "        // Safe: Cancels connection on SSL certificate failure\n"
        "        handler.cancel();\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    findings = scanner.scan_file(java_file, tmp_path)
    assert len(findings) == 0


def test_mob_004_mixed_content_always_allow(tmp_path: Path, scanner: MobileScanner):
    """Verify MIXED_CONTENT_ALWAYS_ALLOW is flagged."""
    java_file = tmp_path / "MixedContentActivity.java"
    java_file.write_text(
        "public class MixedContentActivity {\n"
        "    void config(WebView webView) {\n"
        "        webView.getSettings().setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    findings = scanner.scan_file(java_file, tmp_path)
    mob_004 = [f for f in findings if f.rule_id == "MOB-004"]
    assert len(mob_004) == 1
    assert "Mixed Content" in mob_004[0].title


def test_mob_004_webview_debugging_in_production(tmp_path: Path, scanner: MobileScanner):
    """Verify setWebContentsDebuggingEnabled(true) is flagged."""
    java_file = tmp_path / "DebugActivity.java"
    java_file.write_text(
        "public class DebugActivity {\n"
        "    void onCreate() {\n"
        "        WebView.setWebContentsDebuggingEnabled(true);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    findings = scanner.scan_file(java_file, tmp_path)
    mob_004 = [f for f in findings if f.rule_id == "MOB-004"]
    assert len(mob_004) == 1
    assert "Debugging Enabled" in mob_004[0].title
    assert mob_004[0].severity == Severity.HIGH


def test_mob_004_comments_ignored(tmp_path: Path, scanner: MobileScanner):
    """Verify commented-out insecure WebView configurations are not flagged."""
    java_file = tmp_path / "CommentedActivity.java"
    java_file.write_text(
        "public class CommentedActivity {\n"
        "    void setup() {\n"
        "        // settings.setAllowUniversalAccessFromFileURLs(true);\n"
        "        // settings.setAllowFileAccess(true);\n"
        "        # preferences.javaScriptEnabled = true\n"
        "        /* WebView.setWebContentsDebuggingEnabled(true); */\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    findings = scanner.scan_file(java_file, tmp_path)
    assert len(findings) == 0
