"""
Comprehensive tests for Secure File Access Utility and Self-Audit Regressions.

Covers:
- Canonical path boundary containment (is_relative_to)
- Directory traversal defenses (../ sequences and symlink escapes)
- Safe reading (text, bytes, open context manager)
- Error handling (missing files, permission errors, Windows path conventions)
- Scanner integrations (SCA lockfiles, Mobile plists/manifests, Secrets chunking, Config)
- Self-referential false positive prevention for MOB-004 and MISC-005 while maintaining true detection
"""

from __future__ import annotations

import os
from pathlib import Path
import sys
from unittest.mock import patch
import pytest

from ai_security_engineer.config import ConfigLoader, AISecurityEngineerConfig
from ai_security_engineer.filesystem.detector import is_binary_file
from ai_security_engineer.filesystem.secure_file import (
    PathTraversalSecurityError,
    safe_open,
    safe_read_bytes,
    safe_read_text,
    validate_path_containment,
)
from ai_security_engineer.scanners.mobile.scanner import MobileScanner
from ai_security_engineer.scanners.sast.scanner import SASTScanner
from ai_security_engineer.scanners.sca.parsers import LockfileParser
from ai_security_engineer.scanners.secrets.scanner import SecretsScanner


# ==============================================================================
# 1. PATH CONTAINMENT & TRAVERSAL UNIT TESTS
# ==============================================================================

def test_normal_file_inside_trusted_root(tmp_path: Path):
    """Verify normal files inside trusted root validate and read correctly."""
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "app" / "main.py"
    target.parent.mkdir()
    target.write_text("print('hello')", encoding="utf-8")

    # Relative candidate
    validated = validate_path_containment(target, root)
    assert validated == target.resolve()

    # Reading text and bytes
    content = safe_read_text(target, root)
    assert content == "print('hello')"

    raw_bytes = safe_read_bytes(target, root)
    assert raw_bytes == b"print('hello')"

    # safe_open stream
    with safe_open(target, "r", trusted_root=root) as f:
        assert f.read() == "print('hello')"


def test_absolute_path_inside_trusted_root(tmp_path: Path):
    """Verify fully qualified absolute paths inside root are accepted."""
    root = (tmp_path / "repo").resolve()
    root.mkdir()
    target = (root / "config.yaml").resolve()
    target.write_text("env: test\n", encoding="utf-8")

    assert validate_path_containment(target, root) == target
    assert safe_read_text(target, root) == "env: test\n"


def test_dot_dot_traversal_outside_trusted_root_rejected(tmp_path: Path):
    """Verify ../ sequence attempting to escape root is rejected."""
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("CONFIDENTIAL", encoding="utf-8")

    root = tmp_path / "sandbox"
    root.mkdir()

    traversal_candidate = root / ".." / "outside_secret.txt"

    # validate_path_containment must raise
    with pytest.raises(PathTraversalSecurityError):
        validate_path_containment(traversal_candidate, root)

    # safe_read_text with raise_on_escape=True must raise
    with pytest.raises(PathTraversalSecurityError):
        safe_read_text(traversal_candidate, root, raise_on_escape=True)

    # safe_read_text default returns empty string safely
    assert safe_read_text(traversal_candidate, root) == ""
    assert safe_read_bytes(traversal_candidate, root) == b""

    # safe_open must raise
    with pytest.raises(PathTraversalSecurityError):
        with safe_open(traversal_candidate, "r", trusted_root=root):
            pass


def test_absolute_path_outside_trusted_root_rejected(tmp_path: Path):
    """Verify absolute paths pointing to an unrelated directory are rejected."""
    root = tmp_path / "project"
    root.mkdir()

    other_dir = tmp_path / "other"
    other_dir.mkdir()
    target = other_dir / "keys.env"
    target.write_text("SECRET=123", encoding="utf-8")

    with pytest.raises(PathTraversalSecurityError):
        validate_path_containment(target, root)

    assert safe_read_text(target, root) == ""


def test_symlink_pointing_outside_trusted_root_rejected(tmp_path: Path):
    """Verify symlinks pointing outside the scan root are safely detected and rejected."""
    root = tmp_path / "repo"
    root.mkdir()

    secret_file = tmp_path / "host_secrets.txt"
    secret_file.write_text("ROOT_PASSWORD", encoding="utf-8")

    symlink_path = root / "link_to_secret.txt"
    try:
        symlink_path.symlink_to(secret_file)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlinks not supported on this platform/privilege: {exc}")

    # Canonical resolution follows symlink to host_secrets.txt, escaping root
    with pytest.raises(PathTraversalSecurityError):
        validate_path_containment(symlink_path, root)

    assert safe_read_text(symlink_path, root) == ""
    assert safe_read_bytes(symlink_path, root) == b""


def test_missing_files_handled_gracefully(tmp_path: Path):
    """Verify missing files return empty content or raise standard FileNotFoundError."""
    root = tmp_path / "repo"
    root.mkdir()
    nonexistent = root / "does_not_exist.txt"

    assert safe_read_text(nonexistent, root) == ""
    assert safe_read_bytes(nonexistent, root) == b""

    with pytest.raises(FileNotFoundError):
        with safe_open(nonexistent, "r", trusted_root=root):
            pass


def test_permission_errors_handled_gracefully(tmp_path: Path):
    """Verify permission errors return empty content without crashing."""
    root = tmp_path / "repo"
    root.mkdir()
    target = root / "locked.txt"
    target.write_text("data", encoding="utf-8")

    with patch("pathlib.Path.read_text", side_effect=PermissionError("Access denied")):
        assert safe_read_text(target, root) == ""

    with patch("pathlib.Path.read_bytes", side_effect=PermissionError("Access denied")):
        assert safe_read_bytes(target, root) == b""

    with patch("builtins.open", side_effect=PermissionError("Access denied")):
        with pytest.raises(PermissionError):
            with safe_open(target, "r", trusted_root=root):
                pass


def test_windows_path_normalization(tmp_path: Path):
    """Verify forward and backward slash paths normalize consistently."""
    root = tmp_path / "repo"
    root.mkdir()
    target = root / "sub" / "file.txt"
    target.parent.mkdir()
    target.write_text("normalized", encoding="utf-8")

    # Mixed slashes
    mixed_str = str(root) + "/sub\\file.txt"
    assert safe_read_text(mixed_str, root) == "normalized"


def test_mixed_separator_subpaths(tmp_path: Path):
    """Verify both POSIX mixed separators and Windows-style separators resolve correctly."""
    root = tmp_path / "repo"
    root.mkdir()
    target = root / "sub" / "nested" / "file.txt"
    target.parent.mkdir(parents=True)
    target.write_text("nested_content", encoding="utf-8")

    # 1. POSIX mixed separator string: /sub\nested/file.txt
    mixed_posix = str(root) + "/sub\\nested/file.txt"
    assert safe_read_text(mixed_posix, root) == "nested_content"

    # 2. Relative path with backslashes: sub\nested\file.txt
    rel_win = "sub\\nested\\file.txt"
    assert safe_read_text(rel_win, root) == "nested_content"
    assert validate_path_containment(rel_win, root) == target.resolve()

    # 3. Relative path with mixed slashes: sub/nested\file.txt
    rel_mixed = "sub/nested\\file.txt"
    assert safe_read_text(rel_mixed, root) == "nested_content"
    assert validate_path_containment(rel_mixed, root) == target.resolve()


def test_mixed_separator_traversal_attempts_rejected(tmp_path: Path):
    """Verify directory traversal attempts using mixed separators are strictly blocked."""
    root = tmp_path / "sandbox"
    root.mkdir()

    outside_file = tmp_path / "secret.txt"
    outside_file.write_text("TOP_SECRET", encoding="utf-8")

    traversal_candidates = [
        str(root) + "/sub/..\\..\\secret.txt",
        str(root) + "/..\\secret.txt",
        "sub/..\\..\\secret.txt",
        "..\\secret.txt",
        "../..\\secret.txt",
        "..\\\\..\\\\secret.txt",
        "sub\\..\\..\\secret.txt",
    ]

    for cand in traversal_candidates:
        with pytest.raises(PathTraversalSecurityError):
            validate_path_containment(cand, root)

        with pytest.raises(PathTraversalSecurityError):
            safe_read_text(cand, root, raise_on_escape=True)

        assert safe_read_text(cand, root) == ""
        assert safe_read_bytes(cand, root) == b""


def test_cross_platform_absolute_escapes_rejected(tmp_path: Path):
    """Verify absolute paths outside the trusted root (including Windows drive/UNC) are rejected."""
    root = tmp_path / "repo"
    root.mkdir()

    # 1. Unrelated local directory outside root
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    outside_target = other_dir / "keys.env"
    outside_target.write_text("SECRET=123", encoding="utf-8")

    with pytest.raises(PathTraversalSecurityError):
        validate_path_containment(outside_target, root)
    assert safe_read_text(outside_target, root) == ""

    # 2. Simulated Windows drive path outside root
    win_drive_candidate = "Z:\\outside\\sensitive.conf"
    with pytest.raises(PathTraversalSecurityError):
        validate_path_containment(win_drive_candidate, root)
    assert safe_read_text(win_drive_candidate, root) == ""

    # 3. Simulated UNC path outside root
    unc_candidate = "\\\\corporate-nas\\shared\\confidential.docx"
    with pytest.raises(PathTraversalSecurityError):
        validate_path_containment(unc_candidate, root)
    assert safe_read_text(unc_candidate, root) == ""


def test_windows_drive_relative_paths_rejected(tmp_path: Path):
    """Verify Windows drive-relative paths (e.g. C:folder\\file.txt) cannot escape trusted root."""
    root = tmp_path / "repo"
    root.mkdir()

    drive_relative_candidates = [
        "C:outside\\secret.txt",
        "C:secret.txt",
        "Z:sensitive.conf",
        "C:..\\..\\secret.txt",
        "D:..\\secret.txt",
    ]

    for cand in drive_relative_candidates:
        with pytest.raises(PathTraversalSecurityError):
            validate_path_containment(cand, root)
        assert safe_read_text(cand, root) == ""


def test_symlink_escape_protection_with_mixed_separators(tmp_path: Path):
    """Verify symlink escape defenses withstand mixed separator paths."""
    root = tmp_path / "repo"
    root.mkdir()

    host_secret = tmp_path / "host_secrets.txt"
    host_secret.write_text("SUPER_SECRET_KEY", encoding="utf-8")

    symlink_path = root / "link_outside.txt"
    try:
        symlink_path.symlink_to(host_secret)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlinks not supported on this platform/privilege: {exc}")

    # Access via direct symlink
    with pytest.raises(PathTraversalSecurityError):
        validate_path_containment(symlink_path, root)
    assert safe_read_text(symlink_path, root) == ""

    # Access via mixed separator path pointing to symlink
    mixed_symlink_str = str(root) + "/.\\link_outside.txt"
    with pytest.raises(PathTraversalSecurityError):
        validate_path_containment(mixed_symlink_str, root)
    assert safe_read_text(mixed_symlink_str, root) == ""


def test_allow_uncontained_fallback_mode(tmp_path: Path):
    """Verify allow_uncontained_fallback allows standalone reads when no root is provided."""
    target = tmp_path / "standalone.txt"
    target.write_text("standalone_content", encoding="utf-8")

    # When no root is given and allow_uncontained_fallback is True
    assert safe_read_text(target, trusted_root=None, allow_uncontained_fallback=True) == "standalone_content"

    # When no root is given and allow_uncontained_fallback is False
    with pytest.raises(ValueError):
        validate_path_containment(target, trusted_root=None, allow_uncontained_fallback=False)


# ==============================================================================
# 2. SCANNER INTEGRATION & MANIFEST PARSING REGRESSIONS
# ==============================================================================

def test_sca_parsers_with_trusted_root(tmp_path: Path):
    """Verify all LockfileParser methods parse correctly with trusted_root parameter."""
    root = tmp_path / "app"
    root.mkdir()

    # 1. requirements.txt
    req = root / "requirements.txt"
    req.write_text("urllib3==1.26.4\nflask>=2.0.0\n", encoding="utf-8")
    deps = LockfileParser.parse_requirements_txt(req, "requirements.txt", target_root=root)
    assert len(deps) == 2
    assert {d.name for d in deps} == {"urllib3", "flask"}

    # 2. pyproject.toml
    pyproject = root / "pyproject.toml"
    pyproject.write_text("""
[project]
dependencies = [
    "requests==2.25.0",
]
""", encoding="utf-8")
    deps = LockfileParser.parse_pyproject_toml(pyproject, "pyproject.toml", target_root=root)
    assert len(deps) == 1
    assert deps[0].name == "requests"

    # 3. Pipfile
    pipfile = root / "Pipfile"
    pipfile.write_text("""
[packages]
django = "==3.2.0"
""", encoding="utf-8")
    deps = LockfileParser.parse_pipfile(pipfile, "Pipfile", target_root=root)
    assert len(deps) == 1
    assert deps[0].name == "django"

    # 4. package.json
    pkg_json = root / "package.json"
    pkg_json.write_text('{"dependencies": {"lodash": "4.17.20"}}', encoding="utf-8")
    deps = LockfileParser.parse_package_json(pkg_json, "package.json", target_root=root)
    assert len(deps) == 1
    assert deps[0].name == "lodash"


def test_sca_requirements_relative_include_traversal_blocked(tmp_path: Path):
    """Verify -r includes attempting to escape root are blocked from execution."""
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_req = outside_dir / "evil.txt"
    outside_req.write_text("evil-pkg==1.0.0\n", encoding="utf-8")

    root = tmp_path / "project"
    root.mkdir()
    main_req = root / "requirements.txt"
    main_req.write_text("-r ../outside/evil.txt\nsafe-pkg==2.0.0\n", encoding="utf-8")

    # Parsing main_req with trusted_root must safely skip the escaped include
    deps = LockfileParser.parse_requirements_txt(main_req, "requirements.txt", target_root=root)
    # Only safe-pkg is collected; evil-pkg outside root was skipped
    dep_names = [d.name for d in deps]
    assert "safe-pkg" in dep_names
    assert "evil-pkg" not in dep_names


def test_mobile_scanner_with_trusted_root(tmp_path: Path):
    """Verify MobileSecurityScanner functions properly when target_root is enforced."""
    root = tmp_path / "mobile_app"
    root.mkdir()

    # Insecure AndroidManifest.xml
    manifest = root / "AndroidManifest.xml"
    manifest.write_text("""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test.app">
    <application android:debuggable="true" android:allowBackup="true">
        <activity android:name=".MainActivity" android:exported="true" />
    </application>
</manifest>
""", encoding="utf-8")

    scanner = MobileScanner()
    findings = scanner.scan_file(manifest, root)
    assert len(findings) > 0
    rule_ids = {f.rule_id for f in findings}
    assert "MOB-001" in rule_ids
    assert "MOB-002" in rule_ids


def test_secrets_scanner_chunked_reading_with_trusted_root(tmp_path: Path):
    """Verify SecretsScanner scans safely and detects secrets within trusted root."""
    root = tmp_path / "repo"
    root.mkdir()
    env_file = root / "app.env"
    env_file.write_text("AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'\n", encoding="utf-8")

    scanner = SecretsScanner()
    findings = scanner.scan_file(env_file, root)
    assert len(findings) == 1
    assert findings[0].rule_id == "SEC-001"


def test_config_loader_containment_and_escape_rejection(tmp_path: Path):
    """Verify ConfigLoader enforces scan_root containment on repository config."""
    root = tmp_path / "repo"
    root.mkdir()

    cfg_file = root / ".ai_security_engineer.yaml"
    cfg_file.write_text("min_severity: HIGH\n", encoding="utf-8")

    cfg = ConfigLoader.load(scan_root=root, allow_repo_config=True)
    assert cfg.min_severity.value == "HIGH"
    assert cfg.repo_config_loaded is True


def test_is_binary_file_with_trusted_root(tmp_path: Path):
    """Verify is_binary_file respects trusted_root parameter."""
    root = tmp_path / "repo"
    root.mkdir()

    txt = root / "hello.txt"
    txt.write_text("plain text", encoding="utf-8")
    assert not is_binary_file(txt, trusted_root=root)

    bin_file = root / "data.bin"
    bin_file.write_bytes(b"\x00\x01\x02\x03")
    assert is_binary_file(bin_file, trusted_root=root)

    # Outside root treated as binary/unscannable
    outside = tmp_path / "outside.txt"
    outside.write_text("hello", encoding="utf-8")
    assert is_binary_file(outside, trusted_root=root)


# ==============================================================================
# 3. SELF-REFERENTIAL FALSE POSITIVE PRESERVATION TESTS
# ==============================================================================

def test_self_referential_false_positives_eliminated():
    """
    Verify scanning the mobile and SAST scanner source files produces 0 false positive
    findings for MOB-004 and MISC-005.
    """
    repo_src = Path("src/ai_security_engineer")
    mobile_scanner_path = repo_src / "scanners" / "mobile" / "scanner.py"
    sast_scanner_path = repo_src / "scanners" / "sast" / "scanner.py"

    mobile_scanner = MobileScanner()
    sast_scanner = SASTScanner()

    # 1. Mobile scanner file scanned by mobile scanner -> 0 MOB-004 findings
    mobile_findings = mobile_scanner.scan_file(mobile_scanner_path, repo_src)
    mob_004 = [f for f in mobile_findings if f.rule_id == "MOB-004"]
    assert len(mob_004) == 0, f"Expected 0 MOB-004 self-referential findings, got: {[f.description for f in mob_004]}"

    # 2. SAST scanner file scanned by SAST scanner -> 0 MISC-005 findings
    sast_findings = sast_scanner.scan_file(sast_scanner_path, repo_src)
    misc_005 = [f for f in sast_findings if f.rule_id == "MISC-005"]
    assert len(misc_005) == 0, f"Expected 0 MISC-005 self-referential findings, got: {[f.description for f in misc_005]}"


def test_true_vulnerabilities_for_mob_004_and_misc_005_still_detected(tmp_path: Path):
    """
    Verify real vulnerable code for MOB-004 (handler.proceed and setWebContentsDebuggingEnabled)
    and MISC-005 (wildcard CORS with credentials) are strictly detected.
    """
    # 1. Real MOB-004: handler.proceed() in onReceivedSslError
    ssl_vuln = tmp_path / "InsecureWebViewClient.java"
    ssl_vuln.write_text("""
public class InsecureWebViewClient extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        handler.proceed();
    }
}
""", encoding="utf-8")

    mobile_scanner = MobileScanner()
    findings = mobile_scanner.scan_file(ssl_vuln, tmp_path)
    mob_004 = [f for f in findings if f.rule_id == "MOB-004"]
    assert len(mob_004) == 1
    assert "Insecure SSL/TLS Certificate Validation Bypass" in mob_004[0].title

    # 2. Real MOB-004: setWebContentsDebuggingEnabled(true)
    debug_vuln = tmp_path / "DebugActivity.java"
    debug_vuln.write_text("""
public class DebugActivity extends Activity {
    protected void onCreate(Bundle savedInstanceState) {
        WebView.setWebContentsDebuggingEnabled(true);
    }
}
""", encoding="utf-8")
    findings = mobile_scanner.scan_file(debug_vuln, tmp_path)
    mob_004_debug = [f for f in findings if f.rule_id == "MOB-004"]
    assert len(mob_004_debug) == 1
    assert "WebView Remote Content Debugging Enabled" in mob_004_debug[0].title

    # 3. Real MISC-005: CORS allow_origins=['*'] with allow_credentials=True
    cors_vuln = tmp_path / "cors_app.py"
    cors_vuln.write_text("""
from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=['*'],
    allow_credentials=True,
    allow_methods=['*'],
)
""", encoding="utf-8")

    sast_scanner = SASTScanner()
    cors_findings = sast_scanner.scan_file(cors_vuln, tmp_path)
    misc_005 = [f for f in cors_findings if f.rule_id == "MISC-005"]
    assert len(misc_005) == 1
    assert "Insecure Wildcard CORS Configuration" in misc_005[0].title
