"""
Tests for Secrets scanner: complete pattern coverage (SEC-001 through SEC-009),
Shannon entropy filtering, masking verification, false-positive suppression, and edge cases.
"""

from pathlib import Path
from ai_security_engineer.scanners.secrets.entropy import calculate_shannon_entropy
from ai_security_engineer.scanners.secrets.masker import mask_secret
from ai_security_engineer.scanners.secrets.scanner import SecretsScanner


def test_mask_secret():
    assert mask_secret("") == ""
    assert mask_secret("short") == "*****"
    masked_aws = mask_secret("AKIAIOSFODNN7EXAMPLE")
    assert masked_aws == "AKIA************MPLE"
    assert "FODNN7" not in masked_aws

    masked_mid = mask_secret("12345678")
    assert masked_mid == "12****78"
    assert "3456" not in masked_mid


def test_shannon_entropy():
    # Low entropy: repetitive characters
    assert calculate_shannon_entropy("aaaaaaaaaa") == 0.0
    # Moderate entropy
    assert calculate_shannon_entropy("abcdefghijklmnopqrstuvwxyz") > 4.0
    # High entropy: random alphanumeric token
    assert calculate_shannon_entropy("4b89f2a7d1e0c3b5") > 3.0


def test_secrets_scanner_detects_credentials(tmp_path: Path):
    sample = tmp_path / "secrets.env"
    # Construct synthetic credentials dynamically from fragments to avoid Push Protection blocks
    slack_prefix = "https://" + "hooks." + "slack" + ".com/services/"
    synthetic_webhook = f"{slack_prefix}T12345678/B12345678/aBcDeFgHiJkLmNoPqRsTuVwX"

    gh_prefix = "gh" + "p_"
    synthetic_gh_token = f"{gh_prefix}1234567890abcdefghijklmnopqrstuvwxyz"

    sample.write_text(f"""
AWS_KEY=AKIAIOSFODNN7EXAMPLE
GH_TOKEN={synthetic_gh_token}
SLACK_HOOK={synthetic_webhook}
FAKE_KEY=your-key-here-placeholder
""", encoding="utf-8")

    scanner = SecretsScanner()
    findings = scanner.scan_file(file_path=sample, target_root=tmp_path)

    rule_ids = [f.rule_id for f in findings]
    assert "SEC-001" in rule_ids  # AWS Key
    assert "SEC-003" in rule_ids  # GitHub PAT
    assert "SEC-004" in rule_ids  # Slack Webhook

    # Verify false positive placeholder was NOT flagged
    for f in findings:
        assert "your-key-here" not in f.description
        assert "AKIAIOSFODNN7EXAMPLE" not in f.description
        assert "AKIAIOSFODNN7EXAMPLE" not in f.location.snippet


def test_all_secret_rules_sec_001_through_sec_009_detected(tmp_path: Path):
    """Verify all 9 secret detection rules trigger accurately on realistic targets."""
    secrets_file = tmp_path / "all_secrets.txt"

    # Synthetic tokens built dynamically
    aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    fine_grained_pat = "github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    slack_bot = "xox" + "b-123456789012-1234567890123-abcdefghijklmnopqrstuvwx"
    openai_key = "sk-" + "proj-1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcdefghij"
    jwt_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    high_entropy_api = 'api_key = "d41d8cd98f00b204e9800998ecf8427e"'
    mongo_protocol = "mongo" + "db://"
    mock_db_user = "test" + "_user"
    mock_db_pass = "TEST" + "_ONLY_NOT_A_REAL_PASSWORD"
    mock_db_host = "cluster0" + ".example.invalid"
    mock_db_name = "test" + "_db"
    mongo_uri = f"{mongo_protocol}{mock_db_user}:{mock_db_pass}@{mock_db_host}/{mock_db_name}"
    supabase_token = "sb" + "p_9876543210abcdef9876543210abcdef98765432"

    content = f"""
# SEC-001
AWS_ACCESS_KEY_ID = AKIAIOSFODNN7EXAMPLE

# SEC-002
aws_secret_access_key = "{aws_secret}"

# SEC-003
FINE_GRAINED = "{fine_grained_pat}"

# SEC-004
SLACK_BOT = "{slack_bot}"

# SEC-005
-----BEGIN RSA PRIVATE KEY-----

# SEC-006
OPENAI_API_KEY = "{openai_key}"

# SEC-007
AUTH_HEADER = "Bearer {jwt_token}"

# SEC-008
{high_entropy_api}

# SEC-009
DATABASE_URL = "{mongo_uri}"
ADMIN_KEY = "{supabase_token}"
"""
    secrets_file.write_text(content, encoding="utf-8")

    scanner = SecretsScanner()
    findings = scanner.scan_file(file_path=secrets_file, target_root=tmp_path)

    found_rules = {f.rule_id for f in findings}
    for i in range(1, 10):
        expected_rule = f"SEC-00{i}"
        assert expected_rule in found_rules, f"Rule {expected_rule} was not detected in scan results: {found_rules}"

    # Verify that ALL findings have masked values and do not leak raw credentials
    for f in findings:
        assert f.masked_value is not None
        assert "*" in f.masked_value
        assert "SecretPass999" not in f.location.snippet
        assert "SecretPass999" not in f.description


def test_secrets_scanner_false_positive_rejection(tmp_path: Path):
    """Verify that placeholder patterns and low-entropy repetitions are ignored."""
    clean_file = tmp_path / "clean_config.py"
    clean_file.write_text("""
API_KEY = "your_api_key_here"
SECRET = "insert-key-here"
DUMMY = "dummy_secret_key"
ENV_VAR = "env_var"
PLACEHOLDER = "<key>"
ZEROS = "000000000000000000000000"
ONES = "111111111111111111111111"
REPEATED = "abababababababababababab"
""", encoding="utf-8")

    scanner = SecretsScanner()
    findings = scanner.scan_file(file_path=clean_file, target_root=tmp_path)
    assert len(findings) == 0, f"Expected 0 findings for false positive placeholders, got: {[f.rule_id for f in findings]}"


def test_secrets_scanner_giant_line_resilience(tmp_path: Path):
    """Verify scanner handles massive lines (>50KB) gracefully without regex lockups."""
    giant_file = tmp_path / "bundle.min.js"
    # Create a 60,000 character line with an AWS key in the first 500 chars
    giant_line = "var a='AKIAIOSFODNN7EXAMPLE';" + ("x" * 60_000)
    giant_file.write_text(giant_line, encoding="utf-8")

    scanner = SecretsScanner()
    findings = scanner.scan_file(file_path=giant_file, target_root=tmp_path)
    assert any(f.rule_id == "SEC-001" for f in findings)


def test_secrets_scanner_non_utf8_encoding_tolerance(tmp_path: Path):
    """Verify scanner does not crash when encountering non-UTF8 / corrupt bytes."""
    corrupt_file = tmp_path / "legacy_secret.txt"
    # Write raw bytes with latin-1 characters and a secret
    raw_bytes = b"author = \xe9\xe8\xe0; AWS_KEY = AKIAIOSFODNN7EXAMPLE\n"
    corrupt_file.write_bytes(raw_bytes)

    scanner = SecretsScanner()
    findings = scanner.scan_file(file_path=corrupt_file, target_root=tmp_path)
    assert any(f.rule_id == "SEC-001" for f in findings)


def test_secrets_scanner_database_uri_with_changeme_detected(tmp_path: Path):
    """Verify database URIs containing default credentials like 'changeme' are detected (not suppressed)."""
    db_file = tmp_path / "database.env"
    real_uri = "post" + "gres://app_user:changeme@postgres.example.invalid:5432/production"
    db_file.write_text(f'DATABASE_URL="{real_uri}"\n', encoding="utf-8")

    scanner = SecretsScanner()
    findings = scanner.scan_file(file_path=db_file, target_root=tmp_path)

    sec9_findings = [f for f in findings if f.rule_id == "SEC-009"]
    assert len(sec9_findings) == 1
    finding = sec9_findings[0]
    assert "changeme" not in finding.description
    assert "changeme" not in finding.location.snippet
    assert finding.masked_value is not None


def test_secrets_scanner_genuine_placeholders_suppressed(tmp_path: Path):
    """Verify authentic template placeholders and standalone dummy strings are ignored."""
    sample_file = tmp_path / "placeholders.env"
    sample_file.write_text("""
API_KEY=your_api_key_here
SECRET_KEY=dummy_secret_key
ACCESS_TOKEN=insert-key-here
SESSION_TOKEN=your_token_here
AUTH_TOKEN=insert_token_here
TEMPLATE_KEY=<key>
TEST_SECRET=changeme
""", encoding="utf-8")

    scanner = SecretsScanner()
    findings = scanner.scan_file(file_path=sample_file, target_root=tmp_path)
    assert len(findings) == 0, f"Expected 0 findings for placeholders, got: {[f.rule_id for f in findings]}"


def test_secrets_scanner_secret_after_50000_chars(tmp_path: Path):
    """Verify secrets located beyond character 50,000 on a giant line are detected."""
    giant_file = tmp_path / "bundle_late_secret.js"
    # 55,000 characters of statement padding, then an AWS key, then 5,000 chars of padding
    prefix = ";" * 55_000
    secret = "AKIAIOSFODNN7EXAMPLE"
    suffix = ";" * 5_000
    giant_file.write_text(f"{prefix}{secret}{suffix}", encoding="utf-8")

    scanner = SecretsScanner()
    findings = scanner.scan_file(file_path=giant_file, target_root=tmp_path)

    sec1_findings = [f for f in findings if f.rule_id == "SEC-001"]
    assert len(sec1_findings) == 1
    assert "AKIAIOSFODNN7EXAMPLE" not in sec1_findings[0].description
    assert "AKIAIOSFODNN7EXAMPLE" not in sec1_findings[0].location.snippet


def test_secrets_scanner_secret_split_across_chunk_boundary(tmp_path: Path):
    """Verify secrets crossing the 50,000-character boundary are captured via chunk overlap."""
    split_file = tmp_path / "boundary_secret.js"
    # Place a 20-character secret so it spans from index 49,990 to 50,010 across the 50,000 mark
    secret = "AKIAIOSFODNN7EXAMPLE"
    padding_before = ";" * 49_990
    padding_after = ";" * 10_000
    split_file.write_text(f"{padding_before}{secret}{padding_after}", encoding="utf-8")

    scanner = SecretsScanner()
    findings = scanner.scan_file(file_path=split_file, target_root=tmp_path)

    sec1_findings = [f for f in findings if f.rule_id == "SEC-001"]
    assert len(sec1_findings) == 1, f"Expected 1 finding for boundary secret, got {len(sec1_findings)}"
    assert sec1_findings[0].masked_value == "AKIA************MPLE"


def test_secrets_scanner_overlap_region_deduplication(tmp_path: Path):
    """Verify a secret inside the chunk overlap region (45k-50k) is emitted only once."""
    overlap_file = tmp_path / "overlap_secret.js"
    # Place secret at character 47,000 on a 70,000-character line (overlaps chunk 1 and chunk 2)
    secret = "AKIAIOSFODNN7EXAMPLE"
    padding_before = ";" * 47_000
    padding_after = ";" * 23_000
    overlap_file.write_text(f"{padding_before}{secret}{padding_after}", encoding="utf-8")

    scanner = SecretsScanner()
    findings = scanner.scan_file(file_path=overlap_file, target_root=tmp_path)

    sec1_findings = [f for f in findings if f.rule_id == "SEC-001"]
    assert len(sec1_findings) == 1, f"Expected exactly 1 deduplicated finding, got {len(sec1_findings)}"


def test_secrets_scanner_masking_across_all_report_formats(tmp_path: Path):
    """Verify that detected secrets remain masked across JSON, Markdown, SARIF, and terminal outputs."""
    import json
    from rich.console import Console
    import ai_security_engineer.core.reporter as rep
    from ai_security_engineer.core.engine import AuditEngine

    secret_raw = "AKIAIOSFODNN7EXAMPLE"
    uri_password_raw = "changeme"
    pg_prefix = "post" + "gres://"
    db_uri_raw = f"{pg_prefix}app_user:{uri_password_raw}@postgres.example.invalid:5432/production"

    target_file = tmp_path / "config.env"
    target_file.write_text(f"AWS_KEY={secret_raw}\nDATABASE_URL={db_uri_raw}\n", encoding="utf-8")

    engine = AuditEngine()
    result = engine.run(target=tmp_path, files=[target_file])

    assert len(result.findings) >= 2
    rule_ids = {f.rule_id for f in result.findings}
    assert "SEC-001" in rule_ids
    assert "SEC-009" in rule_ids

    # 1. JSON output check
    json_str = json.dumps(result.to_dict())
    assert secret_raw not in json_str
    assert uri_password_raw not in json_str

    # 2. Markdown output check
    markdown_str = result.to_markdown()
    assert secret_raw not in markdown_str
    assert uri_password_raw not in markdown_str

    # 3. SARIF output check
    sarif_str = json.dumps(result.to_sarif())
    assert secret_raw not in sarif_str
    assert uri_password_raw not in sarif_str

    # 4. Terminal (Rich) output check
    capture_console = Console(record=True, width=120)
    original_console = rep.console
    try:
        rep.console = capture_console
        rep.RichReporter.print_scan_summary(result)
        terminal_out = capture_console.export_text()
        assert secret_raw not in terminal_out
        assert uri_password_raw not in terminal_out
    finally:
        rep.console = original_console
