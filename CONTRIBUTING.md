# Contributing to AI Security Engineer

Thank you for your interest in contributing to **AI Security Engineer**! We are building an open-source, local-first application security auditing CLI that developers can trust to scan their code safely and privately.

---

## 1. Code of Conduct

We are committed to providing a welcoming, inclusive, and harassment-free environment for everyone. Please be respectful, constructive, and collaborative in all communications.

---

## 2. Security First Principle

Because AI Security Engineer is designed to analyze potentially adversarial, untrusted source code, **the security of AI Security Engineer itself is our highest priority**:

1. **No Untrusted Execution:** Never execute code, scripts, or build processes from scanned projects (e.g. no dynamic `eval`, no `setup.py` invocation, no running package managers).
2. **Strict Argument Isolation:** Subprocess invocations (e.g. in `doctor`) must use list arguments with `shell=False` and safe timeouts.
3. **No Unsanitized File Access:** All filesystem interactions must validate path boundaries with `Path.resolve()` and `is_relative_to(scan_root)`. Symlinks that point outside the repository must be detected and safely skipped.
4. **Secret Redaction:** Any detected secret or token must be masked immediately and must never appear in plaintext in logs, terminal outputs, reports, or outgoing local AI prompts.
5. **Zero Telemetry:** AI Security Engineer must never make outbound network connections without explicit user consent.
6. **Approval for Mutations:** Automated fixes must always require explicit developer confirmation (`[y/N]`), provide unified diffs, create backup snapshots (`.ai_security_engineer.bak`), and preserve file permissions.

---

## 3. Development Setup

### Prerequisites

* Python 3.11, 3.12, or 3.13
* Git

### Setup Steps

```bash
# Fork and clone the repository
git clone https://github.com/Aayu126/Ai_Security_Engineer.git
cd Ai_Security_Engineer

# Create a virtual environment
python -m venv .venv

# Activate the virtual environment
# On Linux/macOS:
source .venv/bin/activate
# On Windows (PowerShell):
.venv\Scripts\Activate.ps1

# Install AI Security Engineer in editable mode with development dependencies
pip install -e ".[dev]"
```

---

## 4. Running Tests & Quality Checks

Run the automated test suite locally before submitting a pull request:

```bash
# Run all unit and integration tests
pytest

# Run tests with verbose output
pytest -v

# Run a specific test module
pytest tests/test_security_verification.py
```

All 80+ tests must pass. If you are on Windows, symlink privilege tests will be cleanly skipped unless running in an elevated shell; the full symlink suite is validated automatically on Ubuntu in CI.

---

## 5. Adding New Rules or Heuristics

When contributing a new SAST, SCA, or Secret detection rule:

1. **Register the Rule:** Add the rule definition to `src/ai_security_engineer/core/models.py` or the appropriate scanner catalog with a unique identifier (`SEC-xxx`, `SAST-xxx`, `MISC-xxx`, `SCA-xxx`).
2. **Map to CWE:** Assign an accurate Common Weakness Enumeration (CWE) identifier.
3. **Document in SUPPORTED_CHECKS.md:** Update `docs/SUPPORTED_CHECKS.md` with transparent disclosure of real-world limitations and detection boundaries.
4. **Add Positive and Negative Tests:** Include regression tests verifying that vulnerable patterns are caught and safe patterns do not trigger false positives.
5. **Deterministic Explanation:** Provide a clear, educational remediation explanation in `src/ai_security_engineer/ai/explainer.py`.

---

## 6. Pull Request Guidelines

1. **Branch Naming:** Use clear branch names (e.g., `feat/yaml-scanner`, `fix/cli-table-formatting`).
2. **Target Branch:** Submit pull requests against the `main` branch.
3. **Atomic Commits:** Keep commits focused and logically organized with descriptive commit messages.
4. **Documentation:** Update relevant markdown documentation whenever changing CLI commands, configurations, or rule definitions.
5. **No Regressions:** Verify that all existing security protections remain fully intact.

---

## 7. Reporting Security Vulnerabilities

If you believe you have found a security vulnerability in AI Security Engineer itself, please do **not** file a public issue. Follow our responsible disclosure process detailed in [SECURITY.md](SECURITY.md).
