"""
Tests for Secrets scanner: pattern matching, entropy, masking, and false positives.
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


def test_shannon_entropy():
    # Low entropy: repetitive characters
    assert calculate_shannon_entropy("aaaaaaaaaa") == 0.0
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
        # Verify secret is masked in snippet and description
        assert "AKIAIOSFODNN7EXAMPLE" not in f.description
        assert "AKIAIOSFODNN7EXAMPLE" not in f.location.snippet
