---
name: ai-security-engineer
description: Local-first Application Security Engineer for SAST static code auditing, hardcoded secrets detection, dependency vulnerability checking (SCA), Dockerfile misconfigurations, and automated code remediation.
---

# AI Security Engineer

AI Security Engineer is a local-first, zero-telemetry Application Security tool that audits codebases, configuration files, containers, and dependencies for security flaws and safely applies verified remediations.

## When to Use This Skill

- When auditing a repository, project directory, or deployment bundle for security issues.
- When checking for leaked API keys, tokens, or credentials in code or `.env` files.
- When analyzing Python code for vulnerabilities: command injection (`subprocess`, `os.system`), insecure deserialization (`pickle`, unsafe `yaml.load`), dynamic evaluation (`eval`, `exec`), weak cryptography (`md5`, `sha1`), debug flags in production, and disabled SSL/TLS certificate verification.
- When auditing dependency manifests (`requirements.txt`, `package-lock.json`) for known CVEs.
- When reviewing `Dockerfile` configurations for root container execution (missing `USER` instruction) and cleartext `http://` URLs.
- When safely previewing and applying verified automated remediations (`ai-security-engineer fix`).

## Quick 2-3 Command Usage in Any Project

Copy and paste these commands into the terminal of any target project:

```bash
# 1. Install directly from GitHub
pip install git+https://github.com/Aayu126/Ai_Security_Engineer.git

# 2. Audit the project for security vulnerabilities
ai-security-engineer scan .

# 3. Interactively review and apply verified code fixes (optional)
ai-security-engineer fix
```

Or run directly without installation using `uvx`:
```bash
uvx --from git+https://github.com/Aayu126/Ai_Security_Engineer.git ai-security-engineer scan .
```

## CLI Reference

### 1. Security Scan (`scan`)
```bash
# Standard scan (colored table output, reporting LOW severity and above)
ai-security-engineer scan .

# Filter for HIGH and CRITICAL findings only
ai-security-engineer scan . --severity HIGH

# Export findings for compliance or reporting
ai-security-engineer scan . --format markdown --output security-report.md
ai-security-engineer scan . --format json --output security-report.json
ai-security-engineer scan . --format sarif --output results.sarif

# CI/CD Quality Gate: exit with code 1 if HIGH or CRITICAL issues exist
ai-security-engineer scan . --fail-on HIGH

# Audit and prompt for fixes immediately
ai-security-engineer scan . --fix
```

### 2. Automated Remediation (`fix`)
```bash
# Preview diffs without modifying files
ai-security-engineer fix --dry-run

# Interactively review each proposed fix with [y/N] prompts
ai-security-engineer fix

# Apply all validated fixes non-interactively
ai-security-engineer fix --yes
```

### 3. Diagnostics & Explanations
```bash
# Run diagnostic health checks on scanner engines and runtime
ai-security-engineer doctor

# List all 44 registered security rules and CWE mappings
ai-security-engineer rules

# View educational explanation and remediation steps for a specific rule
ai-security-engineer explain SAST-001
ai-security-engineer explain SEC-001
```

## Safety & Privacy Principles
- **Offline Scanning Engine & Zero Telemetry:** Audits run locally with zero telemetry. Source code, configuration files, and discovered secrets are processed purely on the local workstation and never sent to external servers. (Initial package installation requires standard network access to fetch dependencies).
- **Untrusted Code Safety:** Never executes scanned code, build scripts (`setup.py`), or package install commands.
- **Secret Redaction:** Exposed tokens, API keys, and credentials are automatically masked across all reports and outputs.
- **Approval-Based Fixes:** Fixes require confirmation, pre-check syntax with `ast.parse()`, create `.bak` backups, and restore permissions. (Repeated runs overwrite `.ai_security_engineer.bak` to preserve the state immediately preceding the latest patch).
