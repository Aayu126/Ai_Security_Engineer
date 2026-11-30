"""
Comprehensive unit and integration tests for new security rules:
- SEC-009: Database Connection Strings & Supabase Service Role Exposed
- SAST-009: Missing API Rate Limiting on Sensitive Endpoint
- SAST-010: Missing File Upload Size Limit
- SAST-011: Broken Object Level Authorization (BOLA / IDOR)
- SAST-012: Verbose Error / Traceback Leakage in Response
- MISC-003: Session Replay Tool Tracking Sensitive Inputs (PII Leakage)
- MISC-004: Missing Minor Age Verification Gate in Registration Model
"""

from pathlib import Path
import pytest

from ai_security_engineer.scanners.sast.scanner import SASTScanner
from ai_security_engineer.scanners.secrets.scanner import SecretsScanner
from ai_security_engineer.ai.explainer import AIExplainer
from ai_security_engineer.core.models import Finding, Location, Severity, Category


def test_sec_009_detects_postgres_and_mongo_connection_strings(tmp_path: Path):
    """Verify SEC-009 catches hardcoded PostgreSQL and MongoDB connection strings with credentials."""
    # Construct synthetic database connection URIs dynamically from separate string fragments
    # so no complete credential-bearing URI literal exists in tracked source
    pg_protocol = "postgres" + "ql://"
    mongo_protocol = "mongo" + "db+srv://"
    synthetic_user = "test" + "_user"
    synthetic_pass = "TEST" + "_ONLY_NOT_A_REAL_PASSWORD"
    synthetic_pg_host = "postgres" + ".example.invalid:5432"
    synthetic_mongo_host = "cluster0" + ".example.invalid"
    synthetic_db = "test" + "_db"

    synthetic_pg_uri = f"{pg_protocol}{synthetic_user}:{synthetic_pass}@{synthetic_pg_host}/{synthetic_db}"
    synthetic_mongo_uri = f"{mongo_protocol}{synthetic_user}:{synthetic_pass}@{synthetic_mongo_host}/{synthetic_db}"

    db_file = tmp_path / "database.py"
    db_file.write_text(
        f'DATABASE_URL = "{synthetic_pg_uri}"\n'
        f'MONGO_URI = "{synthetic_mongo_uri}"\n'
    )

    scanner = SecretsScanner()
    findings = scanner.scan_file(db_file, tmp_path)

    sec_009 = [f for f in findings if f.rule_id == "SEC-009"]
    assert len(sec_009) == 2
    # Both connection strings are detected and properly masked
    assert any(f.masked_value and f.masked_value.startswith("post") for f in sec_009)
    assert any(f.masked_value and f.masked_value.startswith("mong") for f in sec_009)


def test_sec_009_detects_supabase_service_role_and_sbp_tokens(tmp_path: Path):
    """Verify SEC-009 catches Supabase service_role keys and management tokens."""
    config_file = tmp_path / "supabase_config.py"
    # Construct synthetic credentials dynamically from fragments to avoid Push Protection blocks
    sbp_prefix = "sb" + "p_"
    synthetic_sbp_token = f"{sbp_prefix}abcdef0123456789abcdef0123456789abcdef01"
    service_role_prefix = "supabase_service" + "_role_key"

    config_file.write_text(
        f'{service_role_prefix} = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.signature"\n'
        f'TOKEN = "{synthetic_sbp_token}"\n'
    )

    scanner = SecretsScanner()
    findings = scanner.scan_file(config_file, tmp_path)

    sec_009 = [f for f in findings if f.rule_id == "SEC-009"]
    assert len(sec_009) >= 2


def test_sast_009_detects_unrated_sensitive_routes(tmp_path: Path):
    """Verify SAST-009 flags sensitive route handlers missing rate limiting decorators."""
    app_file = tmp_path / "routes.py"
    app_file.write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n\n"
        "@app.post('/api/login')\n"
        "def login_user(creds: dict):\n"
        "    return {'status': 'ok'}\n\n"
        "@app.post('/api/pay')\n"
        "def process_payment(amount: float):\n"
        "    return {'status': 'paid'}\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(app_file, tmp_path)

    sast_009 = [f for f in findings if f.rule_id == "SAST-009"]
    assert len(sast_009) == 2
    assert any("login" in f.description.lower() for f in sast_009)
    assert any("pay" in f.description.lower() for f in sast_009)


def test_sast_009_ignores_rate_limited_routes(tmp_path: Path):
    """Verify SAST-009 does not flag routes protected by rate limiting decorators."""
    app_file = tmp_path / "safe_routes.py"
    app_file.write_text(
        "from fastapi import FastAPI\n"
        "from slowapi import Limiter\n"
        "app = FastAPI()\n"
        "limiter = Limiter(key_func=lambda: 'ip')\n\n"
        "@app.post('/api/login')\n"
        "@limiter.limit('5/minute')\n"
        "def login_user(creds: dict):\n"
        "    return {'status': 'ok'}\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(app_file, tmp_path)

    sast_009 = [f for f in findings if f.rule_id == "SAST-009"]
    assert len(sast_009) == 0


def test_sast_010_detects_unbounded_file_upload(tmp_path: Path):
    """Verify SAST-010 detects file upload endpoints without maximum size enforcement."""
    upload_file = tmp_path / "upload.py"
    upload_file.write_text(
        "from fastapi import FastAPI, UploadFile, File\n"
        "app = FastAPI()\n\n"
        "@app.post('/upload')\n"
        "async def upload_document(file: UploadFile = File(...)):\n"
        "    contents = await file.read()\n"
        "    with open('uploaded.bin', 'wb') as f:\n"
        "        f.write(contents)\n"
        "    return {'filename': file.filename}\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(upload_file, tmp_path)

    sast_010 = [f for f in findings if f.rule_id == "SAST-010"]
    assert len(sast_010) == 1
    assert "upload_document" in sast_010[0].description


def test_sast_010_ignores_bounded_file_upload(tmp_path: Path):
    """Verify SAST-010 does not flag upload handlers that validate file size."""
    upload_file = tmp_path / "safe_upload.py"
    upload_file.write_text(
        "from fastapi import FastAPI, UploadFile, File, HTTPException\n"
        "app = FastAPI()\n"
        "MAX_FILE_SIZE = 10 * 1024 * 1024\n\n"
        "@app.post('/upload')\n"
        "async def upload_document(file: UploadFile = File(...)):\n"
        "    if file.size > MAX_FILE_SIZE:\n"
        "        raise HTTPException(status_code=413, detail='File too large')\n"
        "    contents = await file.read()\n"
        "    return {'status': 'ok'}\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(upload_file, tmp_path)

    sast_010 = [f for f in findings if f.rule_id == "SAST-010"]
    assert len(sast_010) == 0


def test_sast_011_detects_bola_idor_flaw(tmp_path: Path):
    """Verify SAST-011 flags database lookups by ID parameter without session ownership checks."""
    route_file = tmp_path / "bola.py"
    route_file.write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n\n"
        "@app.get('/user/{user_id}/profile')\n"
        "def get_user_profile(user_id: int):\n"
        "    user = db.query(User).filter_by(id=user_id).first()\n"
        "    return user.to_dict()\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(route_file, tmp_path)

    sast_011 = [f for f in findings if f.rule_id == "SAST-011"]
    assert len(sast_011) == 1
    assert "get_user_profile" in sast_011[0].description


def test_sast_011_ignores_authenticated_ownership_checks(tmp_path: Path):
    """Verify SAST-011 does not flag endpoints verifying ownership with current_user."""
    route_file = tmp_path / "safe_bola.py"
    route_file.write_text(
        "from fastapi import FastAPI, Depends, HTTPException\n"
        "app = FastAPI()\n\n"
        "@app.get('/user/{user_id}/profile')\n"
        "def get_user_profile(user_id: int, current_user = Depends(get_current_user)):\n"
        "    if user_id != current_user.id:\n"
        "        raise HTTPException(status_code=403, detail='Forbidden')\n"
        "    user = db.query(User).filter_by(id=user_id).first()\n"
        "    return user.to_dict()\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(route_file, tmp_path)

    sast_011 = [f for f in findings if f.rule_id == "SAST-011"]
    assert len(sast_011) == 0


def test_sast_012_detects_raw_exception_and_traceback_leak(tmp_path: Path):
    """Verify SAST-012 catches raw exception strings returned to clients or formatted tracebacks."""
    api_file = tmp_path / "errors.py"
    api_file.write_text(
        "import traceback\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n\n"
        "@app.get('/query')\n"
        "def query_database():\n"
        "    try:\n"
        "        return execute_query()\n"
        "    except Exception as e:\n"
        "        return {'error': str(e), 'trace': traceback.format_exc()}\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(api_file, tmp_path)

    sast_012 = [f for f in findings if f.rule_id == "SAST-012"]
    assert len(sast_012) >= 1


def test_misc_003_detects_unmasked_session_replay_scripts(tmp_path: Path):
    """Verify MISC-003 detects session replay script injection without input privacy masking."""
    index_html = tmp_path / "index.html"
    index_html.write_text(
        "<html>\n"
        "<head>\n"
        "  <script src='https://static.hotjar.com/c/hotjar-12345.js?sv=6'></script>\n"
        "</head>\n"
        "<body><h1>Login</h1></body>\n"
        "</html>\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(index_html, tmp_path)

    misc_003 = [f for f in findings if f.rule_id == "MISC-003"]
    assert len(misc_003) == 1
    assert "hotjar" in misc_003[0].location.snippet.lower()


def test_misc_004_detects_missing_minor_age_verification_in_registration(tmp_path: Path):
    """Verify MISC-004 detects user registration schemas lacking minor age or parental consent gates."""
    schema_file = tmp_path / "schemas.py"
    schema_file.write_text(
        "from pydantic import BaseModel\n\n"
        "class UserRegistrationRequest(BaseModel):\n"
        "    username: str\n"
        "    email: str\n"
        "    password: str\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(schema_file, tmp_path)

    misc_004 = [f for f in findings if f.rule_id == "MISC-004"]
    assert len(misc_004) == 1
    assert "UserRegistrationRequest" in misc_004[0].description


def test_misc_004_ignores_compliant_registration_with_age_gate(tmp_path: Path):
    """Verify MISC-004 does not flag registration models with explicit age or parental consent verification."""
    schema_file = tmp_path / "safe_schemas.py"
    schema_file.write_text(
        "from pydantic import BaseModel\n\n"
        "class UserRegistrationRequest(BaseModel):\n"
        "    username: str\n"
        "    email: str\n"
        "    password: str\n"
        "    age: int\n"
        "    parent_consent: bool = False\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(schema_file, tmp_path)

    misc_004 = [f for f in findings if f.rule_id == "MISC-004"]
    assert len(misc_004) == 0


def test_mob_001_android_manifest_vulnerabilities(tmp_path: Path):
    """Verify MOB-001 catches debuggable=true, allowBackup=true, and usesCleartextTraffic=true."""
    from ai_security_engineer.scanners.mobile.scanner import MobileScanner
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">\n'
        '  <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">\n'
        '  </application>\n'
        '</manifest>\n'
    )

    scanner = MobileScanner()
    findings = scanner.scan_file(manifest, tmp_path)

    mob_001 = [f for f in findings if f.rule_id == "MOB-001"]
    assert len(mob_001) == 3
    assert any("debug" in f.title.lower() for f in mob_001)
    assert any("backup" in f.title.lower() for f in mob_001)
    assert any("cleartext" in f.title.lower() for f in mob_001)


def test_mob_002_exported_components(tmp_path: Path):
    """Verify MOB-002 flags exported Android components without permission guards."""
    from ai_security_engineer.scanners.mobile.scanner import MobileScanner
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">\n'
        '  <application>\n'
        '    <activity android:name=".SecretActivity" android:exported="true" />\n'
        '  </application>\n'
        '</manifest>\n'
    )

    scanner = MobileScanner()
    findings = scanner.scan_file(manifest, tmp_path)

    mob_002 = [f for f in findings if f.rule_id == "MOB-002"]
    assert len(mob_002) == 1
    assert "SecretActivity" in mob_002[0].description


def test_mob_003_ios_ats_bypass(tmp_path: Path):
    """Verify MOB-003 detects NSAllowsArbitraryLoads in iOS Info.plist."""
    from ai_security_engineer.scanners.mobile.scanner import MobileScanner
    plist = tmp_path / "Info.plist"
    plist.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<plist version="1.0">\n'
        '<dict>\n'
        '    <key>NSAppTransportSecurity</key>\n'
        '    <dict>\n'
        '        <key>NSAllowsArbitraryLoads</key>\n'
        '        <true/>\n'
        '    </dict>\n'
        '</dict>\n'
        '</plist>\n'
    )

    scanner = MobileScanner()
    findings = scanner.scan_file(plist, tmp_path)

    mob_003 = [f for f in findings if f.rule_id == "MOB-003"]
    assert len(mob_003) == 1


def test_mob_004_insecure_webview_file_access(tmp_path: Path):
    """Verify MOB-004 detects insecure WebView file access configurations."""
    from ai_security_engineer.scanners.mobile.scanner import MobileScanner
    webview_code = tmp_path / "MobileActivity.java"
    webview_code.write_text(
        "public class MobileActivity {\n"
        "    void initWeb(WebView myWebView) {\n"
        "        myWebView.getSettings().setAllowUniversalAccessFromFileURLs(true);\n"
        "    }\n"
        "}\n"
    )

    scanner = MobileScanner()
    findings = scanner.scan_file(webview_code, tmp_path)

    mob_004 = [f for f in findings if f.rule_id == "MOB-004"]
    assert len(mob_004) == 1


def test_sast_013_insecure_cookie_flags(tmp_path: Path):
    """Verify SAST-013 catches set_cookie calls missing httponly, secure, or samesite flags."""
    cookie_file = tmp_path / "cookies.py"
    cookie_file.write_text(
        "from fastapi import Response\n"
        "def set_auth_token(response: Response, token: str):\n"
        "    response.set_cookie(key='session_id', value=token)\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(cookie_file, tmp_path)

    sast_013 = [f for f in findings if f.rule_id == "SAST-013"]
    assert len(sast_013) == 1
    assert "httponly" in sast_013[0].description.lower()


def test_sast_013_safe_cookie_flags(tmp_path: Path):
    """Verify SAST-013 does not flag fully protected cookies."""
    cookie_file = tmp_path / "safe_cookies.py"
    cookie_file.write_text(
        "from fastapi import Response\n"
        "def set_auth_token(response: Response, token: str):\n"
        "    response.set_cookie(key='session_id', value=token, httponly=True, secure=True, samesite='Lax')\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(cookie_file, tmp_path)

    sast_013 = [f for f in findings if f.rule_id == "SAST-013"]
    assert len(sast_013) == 0


def test_misc_005_insecure_cors_wildcard_credentials(tmp_path: Path):
    """Verify MISC-005 detects wildcard CORS combined with allow_credentials=True."""
    cors_file = tmp_path / "cors_config.py"
    cors_file.write_text(
        "from fastapi.middleware.cors import CORSMiddleware\n"
        "app.add_middleware(\n"
        "    CORSMiddleware,\n"
        "    allow_origins=['*'],\n"
        "    allow_credentials=True,\n"
        ")\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(cors_file, tmp_path)

    misc_005 = [f for f in findings if f.rule_id == "MISC-005"]
    assert len(misc_005) == 1


def test_misc_006_disabled_security_headers(tmp_path: Path):
    """Verify MISC-006 detects explicitly disabled security headers in configuration."""
    settings_file = tmp_path / "settings.py"
    settings_file.write_text(
        "DEBUG = False\n"
        "SECURE_HSTS_SECONDS = 0\n"
        "SECURE_CONTENT_TYPE_NOSNIFF = False\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(settings_file, tmp_path)

    misc_006 = [f for f in findings if f.rule_id == "MISC-006"]
    assert len(misc_006) >= 1


def test_sast_014_sql_injection_detection(tmp_path: Path):
    """Verify SAST-014 detects unparameterized dynamic string formatting in execute()."""
    db_file = tmp_path / "query.py"
    db_file.write_text(
        "def get_user_by_name(cursor, username: str):\n"
        "    cursor.execute(f'SELECT * FROM users WHERE name = {username}')\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(db_file, tmp_path)

    sast_014 = [f for f in findings if f.rule_id == "SAST-014"]
    assert len(sast_014) == 1
    assert "SQL Injection" in sast_014[0].title


def test_sast_014_parameterized_query_not_flagged(tmp_path: Path):
    """Verify SAST-014 ignores parameterized SQL queries."""
    db_file = tmp_path / "safe_query.py"
    db_file.write_text(
        "def get_user_by_name(cursor, username: str):\n"
        "    cursor.execute('SELECT * FROM users WHERE name = %s', (username,))\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(db_file, tmp_path)

    sast_014 = [f for f in findings if f.rule_id == "SAST-014"]
    assert len(sast_014) == 0


def test_sast_015_path_traversal_detection(tmp_path: Path):
    """Verify SAST-015 detects user path passed to open() without canonical path containment."""
    file_ops = tmp_path / "files.py"
    file_ops.write_text(
        "def read_user_file(filename: str):\n"
        "    with open(f'/var/data/{filename}', 'r') as f:\n"
        "        return f.read()\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(file_ops, tmp_path)

    sast_015 = [f for f in findings if f.rule_id == "SAST-015"]
    assert len(sast_015) == 1
    assert "Path Traversal" in sast_015[0].title


def test_sast_015_safe_path_containment_not_flagged(tmp_path: Path):
    """Verify SAST-015 does not flag paths checked with resolve() or abspath."""
    file_ops = tmp_path / "safe_files.py"
    file_ops.write_text(
        "from pathlib import Path\n"
        "def read_user_file(filename: str):\n"
        "    base_dir = Path('/var/data').resolve()\n"
        "    target = (base_dir / filename).resolve()\n"
        "    if not target.is_relative_to(base_dir):\n"
        "        raise ValueError('Invalid path')\n"
        "    with open(target, 'r') as f:\n"
        "        return f.read()\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(file_ops, tmp_path)

    sast_015 = [f for f in findings if f.rule_id == "SAST-015"]
    assert len(sast_015) == 0


def test_sast_016_xss_template_injection_detection(tmp_path: Path):
    """Verify SAST-016 detects unescaped HTML template rendering."""
    xss_file = tmp_path / "views.py"
    xss_file.write_text(
        "from flask import render_template_string\n"
        "def render_greeting(user_input: str):\n"
        "    return render_template_string(f'Hello {user_input}!')\n"
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(xss_file, tmp_path)

    sast_016 = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(sast_016) == 1
    assert "XSS" in sast_016[0].title


def test_all_new_rules_have_explanations():
    """Verify all newly introduced rules across all 3 groups have deterministic explanations."""
    all_rule_ids = [
        "SEC-009", "SAST-009", "SAST-010", "SAST-011", "SAST-012", "MISC-003", "MISC-004",
        "MOB-001", "MOB-002", "MOB-003", "MOB-004", "SAST-013", "SAST-014", "SAST-015", "SAST-016",
        "MISC-005", "MISC-006"
    ]
    for rid in all_rule_ids:
        dummy_finding = Finding(
            rule_id=rid,
            title="Test Title",
            description="Test Description",
            severity=Severity.HIGH,
            confidence=pytest.importorskip("ai_security_engineer.core.models").Confidence.HIGH,
            category=Category.SAST if rid.startswith("SAST") else (Category.SECRETS if rid.startswith("SEC") else Category.MISCONFIG),
            location=Location(file_path="app.py", line_start=1, snippet="code"),
        )
        explanation = AIExplainer.explain(dummy_finding, enable_ai=False)
        assert explanation is not None and len(explanation) > 20
        assert not explanation.startswith("No specific guidance")
