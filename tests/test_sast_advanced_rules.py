"""
Comprehensive test suite for enhanced SAST rules:
- SAST-014: SQL Injection (string concatenation, f-strings, format, %, text(), parameterized vs dynamic)
- SAST-016: Cross-Site Scripting (HTMLResponse, Markup, mark_safe, Jinja2, escaping)
- SAST-011: BOLA / IDOR (route params, ORM lookups, auth decorators, FastAPI dependencies, public catalog)
- SAST-015: Path Traversal (open, os.path.join, Path division, is_relative_to, basename, secure_filename)
"""

from pathlib import Path
from ai_security_engineer.scanners.sast.scanner import SASTScanner


# =============================================================================
# SAST-014: SQL Injection Tests
# =============================================================================

def test_sast_014_string_concatenation_detected(tmp_path: Path):
    """Verify SQL injection via + string concatenation in execute()."""
    target = tmp_path / "sqli_concat.py"
    target.write_text("""
def find_user(cursor, username: str):
    sql = "SELECT * FROM users WHERE name = '" + username + "'"
    cursor.execute(sql)
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    sqli = [f for f in findings if f.rule_id == "SAST-014"]
    assert len(sqli) == 1
    assert "string concatenation" in sqli[0].description


def test_sast_014_str_format_and_percent_detected(tmp_path: Path):
    """Verify SQL injection via str.format() and % formatting."""
    target = tmp_path / "sqli_formatting.py"
    target.write_text("""
def query_with_format(cursor, account_id: str, email: str):
    cursor.execute("SELECT * FROM accounts WHERE id = {}".format(account_id))
    cursor.execute("SELECT * FROM users WHERE email = '%s'" % email)
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    sqli = [f for f in findings if f.rule_id == "SAST-014"]
    assert len(sqli) == 2


def test_sast_014_sqlalchemy_text_unsafe_interpolation_detected(tmp_path: Path):
    """Verify SAST-014 flags sqlalchemy.text() when passed dynamic unparameterized queries."""
    target = tmp_path / "sqli_sqlalchemy.py"
    target.write_text("""
from sqlalchemy import text

def query_sqlalchemy(session, user_id: str):
    stmt = text(f"SELECT * FROM profiles WHERE user_id = {user_id}")
    session.execute(stmt)
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    sqli = [f for f in findings if f.rule_id == "SAST-014"]
    assert len(sqli) >= 1
    assert any("text" in f.description.lower() for f in sqli)


def test_sast_014_connection_execute_detected(tmp_path: Path):
    """Verify SQL injection in connection.execute() calls."""
    target = tmp_path / "sqli_conn.py"
    target.write_text("""
def delete_record(conn, record_id: int):
    conn.execute(f"DELETE FROM records WHERE id = {record_id}")
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    sqli = [f for f in findings if f.rule_id == "SAST-014"]
    assert len(sqli) == 1


def test_sast_014_safe_parameterized_queries_not_flagged(tmp_path: Path):
    """Verify parameterized DB-API and SQLAlchemy queries are never flagged."""
    target = tmp_path / "sqli_safe.py"
    target.write_text("""
from sqlalchemy import text

def safe_queries(cursor, session, user_id: int, username: str):
    # DB-API tuple parameterization
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    cursor.execute("SELECT * FROM users WHERE name = ?", (username,))
    
    # SQLAlchemy bound parameters
    stmt = text("SELECT * FROM users WHERE id = :id")
    session.execute(stmt, {"id": user_id})
    
    # Static queries
    cursor.execute("SELECT id, name FROM categories ORDER BY name")
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    sqli = [f for f in findings if f.rule_id == "SAST-014"]
    assert len(sqli) == 0, f"Expected 0 findings for safe parameterized queries, got: {[f.description for f in sqli]}"


# =============================================================================
# SAST-016: Cross-Site Scripting (XSS) Tests
# =============================================================================

def test_sast_016_html_response_and_markup_detected(tmp_path: Path):
    """Verify XSS detection in HTMLResponse and Markup with dynamic strings."""
    target = tmp_path / "xss_views.py"
    target.write_text("""
from fastapi.responses import HTMLResponse
from markupsafe import Markup

def view_profile(user_input: str):
    raw_html = f"<div>Welcome {user_input}!</div>"
    return HTMLResponse(content=raw_html)

def make_badge(label: str):
    return Markup(f"<span class='badge'>{label}</span>")
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 2


def test_sast_016_django_mark_safe_detected(tmp_path: Path):
    """Verify XSS detection in Django mark_safe with unescaped user string."""
    target = tmp_path / "xss_django.py"
    target.write_text("""
from django.utils.safestring import mark_safe

def render_bio(user_bio: str):
    return mark_safe(f"<p>{user_bio}</p>")
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 1
    assert "mark_safe" in xss[0].title


def test_sast_016_response_text_html_detected(tmp_path: Path):
    """Verify XSS in Flask Response with text/html mimetype."""
    target = tmp_path / "xss_flask_resp.py"
    target.write_text("""
from flask import Response

def error_page(error_msg: str):
    return Response(f"<h1>Error: {error_msg}</h1>", mimetype="text/html")
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 1


def test_sast_016_safely_escaped_html_not_flagged(tmp_path: Path):
    """Verify that html.escape() or safe template variables are not falsely flagged."""
    target = tmp_path / "xss_safe.py"
    target.write_text("""
import html
from fastapi.responses import HTMLResponse
from flask import render_template_string

def safe_greeting(user_input: str):
    # Properly escaped variable
    safe_name = html.escape(user_input)
    response = HTMLResponse(f"<h1>Hello {safe_name}</h1>")
    
    # Static template with Jinja auto-escaping
    rendered = render_template_string("<h1>Hello {{ name }}</h1>", name=user_input)
    
    # Static HTML response
    static_page = HTMLResponse("<html><body><h1>Static Title</h1></body></html>")
    return response
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 0, f"Expected 0 findings for safe HTML rendering, got: {[f.description for f in xss]}"


# =============================================================================
# SAST-011: BOLA / IDOR Tests
# =============================================================================

def test_sast_011_unprotected_document_lookup_detected(tmp_path: Path):
    """Verify BOLA/IDOR detection on route taking document_id without user session check."""
    target = tmp_path / "bola_routes.py"
    target.write_text("""
from fastapi import APIRouter

router = APIRouter()

@router.get("/documents/{document_id}")
async def get_document(document_id: str, db):
    doc = db.query(Document).filter_by(id=document_id).first()
    return doc
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    bola = [f for f in findings if f.rule_id == "SAST-011"]
    assert len(bola) == 1
    assert "document_id" in bola[0].description


def test_sast_011_safe_authenticated_session_not_flagged(tmp_path: Path):
    """Verify BOLA/IDOR is not flagged when session user verification is in place."""
    target = tmp_path / "bola_safe_session.py"
    target.write_text("""
from flask import Blueprint, session

bp = Blueprint("account", __name__)

@bp.route("/accounts/<account_id>")
def get_account(account_id: str, db):
    # Verified against authenticated user session
    user_id = session["user_id"]
    return db.query(Account).filter_by(id=account_id, owner_id=user_id).first()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    bola = [f for f in findings if f.rule_id == "SAST-011"]
    assert len(bola) == 0


def test_sast_011_public_catalog_endpoint_not_flagged(tmp_path: Path):
    """Verify genuine public content routes with explicit public visibility filter are not flagged as IDOR."""
    target = tmp_path / "bola_public.py"
    target.write_text("""
from fastapi import APIRouter

router = APIRouter()

@router.get("/catalog/products/{product_id}")
def get_public_product(product_id: int, db):
    return db.query(Product).filter_by(id=product_id, is_public=True).first()

@router.get("/blog/articles/{article_id}")
def get_public_article(article_id: int, db):
    return db.query(Article).filter_by(id=article_id, published=True).first()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    bola = [f for f in findings if f.rule_id == "SAST-011"]
    assert len(bola) == 0


def test_sast_011_public_order_invoice_detected(tmp_path: Path):
    """Verify private order endpoint named get_public_order_invoice is flagged despite 'public' in name."""
    target = tmp_path / "bola_order.py"
    target.write_text("""
from fastapi import APIRouter

router = APIRouter()

@router.get("/orders/{order_id}/invoice")
def get_public_order_invoice(order_id: int, db):
    # Private entity 'Order' queried directly without user session ownership
    return db.query(Order).filter_by(id=order_id).first()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    bola = [f for f in findings if f.rule_id == "SAST-011"]
    assert len(bola) == 1
    assert "get_public_order_invoice" in bola[0].description


def test_sast_011_user_product_detected(tmp_path: Path):
    """Verify endpoint accessing user-specific records (UserProduct) without user filtering is flagged."""
    target = tmp_path / "bola_user_product.py"
    target.write_text("""
from fastapi import APIRouter

router = APIRouter()

@router.get("/products/user/{product_id}")
def get_user_product(product_id: int, db):
    return db.query(UserProduct).filter_by(id=product_id).first()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    bola = [f for f in findings if f.rule_id == "SAST-011"]
    assert len(bola) == 1


def test_sast_011_authenticated_route_medium_confidence(tmp_path: Path):
    """Verify authenticated route (Depends(get_current_user)) without ownership query is flagged with MEDIUM confidence."""
    from ai_security_engineer.core.models import Confidence
    target = tmp_path / "bola_auth_medium.py"
    target.write_text("""
from fastapi import APIRouter, Depends

router = APIRouter()

@router.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, db, current_user = Depends(get_current_user)):
    # Authenticated via Depends, but query lacks ownership filter user_id=current_user.id
    return db.query(Invoice).filter_by(id=invoice_id).first()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    bola = [f for f in findings if f.rule_id == "SAST-011"]
    assert len(bola) == 1
    assert bola[0].confidence == Confidence.MEDIUM


def test_sast_011_explicit_ownership_verification_safe(tmp_path: Path):
    """Verify explicit ownership verification in comparison or query filter is not flagged."""
    target = tmp_path / "bola_explicit_safe.py"
    target.write_text("""
from fastapi import APIRouter, Depends, HTTPException

router = APIRouter()

@router.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, db, current_user = Depends(get_current_user)):
    invoice = db.query(Invoice).filter_by(id=invoice_id, user_id=current_user.id).first()
    return invoice
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    bola = [f for f in findings if f.rule_id == "SAST-011"]
    assert len(bola) == 0


# =============================================================================
# SAST-016: Sanitizer Trust and Context-Specific XSS Tests
# =============================================================================

def test_sast_016_custom_clean_strip_detected(tmp_path: Path):
    """Verify custom clean() function that only calls .strip() is not trusted and flagged for XSS."""
    target = tmp_path / "xss_custom_clean.py"
    target.write_text("""
from fastapi.responses import HTMLResponse

def clean(val: str) -> str:
    return val.strip()

def render_profile(user_input: str):
    cleaned = clean(user_input)
    html = f"<div>User: {cleaned}</div>"
    return HTMLResponse(content=html)
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 1
    assert "XSS" in xss[0].title


def test_sast_016_custom_sanitize_detected(tmp_path: Path):
    """Verify custom sanitize() function that does not escape HTML is not trusted and flagged for XSS."""
    target = tmp_path / "xss_custom_sanitize.py"
    target.write_text("""
from fastapi.responses import HTMLResponse

def sanitize(val: str) -> str:
    return val.replace("admin", "user")

def render_comment(comment: str):
    sanitized = sanitize(comment)
    html = f"<p>Comment: {sanitized}</p>"
    return HTMLResponse(content=html)
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 1


def test_sast_016_javascript_context_detected(tmp_path: Path):
    """Verify HTML escaping is NOT treated as safe inside a <script> JavaScript context."""
    target = tmp_path / "xss_js_context.py"
    target.write_text("""
import html
from fastapi.responses import HTMLResponse

def render_js(user_data: str):
    escaped = html.escape(user_data)
    # html.escape does not protect against JS string breakouts or expression injection
    script_html = f"<script>var userData = '{escaped}';</script>"
    return HTMLResponse(content=script_html)
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 1
    assert "JavaScript" in xss[0].description


def test_sast_016_javascript_url_context_detected(tmp_path: Path):
    """Verify unsafe javascript: URL context is flagged even if escaped."""
    target = tmp_path / "xss_js_url.py"
    target.write_text("""
import html
from fastapi.responses import HTMLResponse

def render_link(user_action: str):
    escaped = html.escape(user_action)
    link_html = f"<a href=\\"javascript:{escaped}\\">Click to execute</a>"
    return HTMLResponse(content=link_html)
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 1
    assert "URL context" in xss[0].description


def test_sast_016_jinja2_template_autoescape_safe(tmp_path: Path):
    """Verify Jinja2 Template configured with autoescape=True is not falsely flagged."""
    target = tmp_path / "xss_jinja_safe.py"
    target.write_text("""
from jinja2 import Template

def render_safe_template(user_name: str):
    tmpl = Template("<h1>Hello {{ name }}</h1>", autoescape=True)
    return tmpl.render(name=user_name)
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 0


# =============================================================================
# SAST-015: Path Traversal Tests
# =============================================================================

def test_sast_015_os_path_join_traversal_detected(tmp_path: Path):
    """Verify path traversal when os.path.join() with user input is passed to open()."""
    target = tmp_path / "traversal_join.py"
    target.write_text("""
import os

UPLOAD_DIR = "/var/app/uploads"

def download_file(filename: str):
    filepath = os.path.join(UPLOAD_DIR, filename)
    with open(filepath, "rb") as f:
        return f.read()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    traversal = [f for f in findings if f.rule_id == "SAST-015"]
    assert len(traversal) == 1
    assert "Path Traversal" in traversal[0].title


def test_sast_015_pathlib_composition_traversal_detected(tmp_path: Path):
    """Verify path traversal when Path / user_input is read without boundary check."""
    target = tmp_path / "traversal_pathlib.py"
    target.write_text("""
from pathlib import Path

BASE_DIR = Path("/var/app/files")

def fetch_document(doc_name: str):
    target = BASE_DIR / doc_name
    return target.read_text()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    traversal = [f for f in findings if f.rule_id == "SAST-015"]
    assert len(traversal) == 1


def test_sast_015_safe_containment_checks_not_flagged(tmp_path: Path):
    """Verify paths protected with is_relative_to, basename, or secure_filename are not flagged."""
    target = tmp_path / "traversal_safe.py"
    target.write_text("""
import os
from pathlib import Path
from werkzeug.utils import secure_filename

BASE_DIR = Path("/var/app/uploads").resolve()

def safe_download_1(filename: str):
    safe_name = secure_filename(filename)
    filepath = BASE_DIR / safe_name
    with open(filepath, "rb") as f:
        return f.read()

def safe_download_2(filename: str):
    clean_name = os.path.basename(filename)
    filepath = os.path.join(str(BASE_DIR), clean_name)
    with open(filepath, "r") as f:
        return f.read()

def safe_download_3(user_path: str):
    target = (BASE_DIR / user_path).resolve()
    if not target.is_relative_to(BASE_DIR):
        raise ValueError("Directory traversal attempt")
    return target.read_text()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    traversal = [f for f in findings if f.rule_id == "SAST-015"]
    assert len(traversal) == 0, f"Expected 0 findings for safely validated paths, got: {[f.description for f in traversal]}"


def test_sast_015_unsafe_startswith_detected(tmp_path: Path):
    """Verify startswith() without directory separator (e.g. uploads vs uploads_evil) is flagged as unsafe."""
    target = tmp_path / "traversal_unsafe_startswith.py"
    target.write_text("""
import os

BASE_DIR = "/var/app/uploads"

def read_upload(user_path: str):
    target = os.path.abspath(os.path.join(BASE_DIR, user_path))
    # Insecure: /var/app/uploads_evil/secret.txt matches startswith('/var/app/uploads')
    if not target.startswith(BASE_DIR):
        raise ValueError("Invalid path")
    with open(target, "r") as f:
        return f.read()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    traversal = [f for f in findings if f.rule_id == "SAST-015"]
    assert len(traversal) == 1
    assert "Path Traversal" in traversal[0].title


def test_sast_015_commonpath_safe(tmp_path: Path):
    """Verify os.path.commonpath containment is recognized as safe."""
    target = tmp_path / "traversal_commonpath_safe.py"
    target.write_text("""
import os

BASE_DIR = "/var/app/uploads"

def read_upload(user_path: str):
    target = os.path.abspath(os.path.join(BASE_DIR, user_path))
    if os.path.commonpath([BASE_DIR, target]) != BASE_DIR:
        raise ValueError("Path traversal detected")
    with open(target, "r") as f:
        return f.read()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    traversal = [f for f in findings if f.rule_id == "SAST-015"]
    assert len(traversal) == 0


def test_sast_015_safe_join_safe(tmp_path: Path):
    """Verify werkzeug safe_join is recognized as safe containment."""
    target = tmp_path / "traversal_safe_join.py"
    target.write_text("""
from werkzeug.security import safe_join

BASE_DIR = "/var/app/uploads"

def read_upload(filename: str):
    safe_target = safe_join(BASE_DIR, filename)
    with open(safe_target, "r") as f:
        return f.read()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    traversal = [f for f in findings if f.rule_id == "SAST-015"]
    assert len(traversal) == 0


def test_sast_015_trailing_separator_startswith_safe(tmp_path: Path):
    """Verify startswith with trailing separator (+ os.sep or + '/') is recognized as safe containment."""
    target = tmp_path / "traversal_sep_safe.py"
    target.write_text("""
import os

BASE_DIR = "/var/app/uploads"

def read_upload(user_path: str):
    target = os.path.abspath(os.path.join(BASE_DIR, user_path))
    if not target.startswith(BASE_DIR + os.sep):
        raise ValueError("Traversal blocked")
    with open(target, "r") as f:
        return f.read()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    traversal = [f for f in findings if f.rule_id == "SAST-015"]
    assert len(traversal) == 0


def test_sast_015_dot_dot_and_encoded_traversal_detected(tmp_path: Path):
    """Verify traversal sequences like ../secret.txt and uncontained dynamic paths are flagged."""
    target = tmp_path / "traversal_sequences.py"
    target.write_text("""
import os

BASE_DIR = "/var/app/uploads"

def delete_user_file(filename: str):
    # Dynamic path without containment
    path = os.path.join(BASE_DIR, filename)
    os.remove(path)
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    traversal = [f for f in findings if f.rule_id == "SAST-015"]
    assert len(traversal) == 1


# =============================================================================
# AST Function & Scope Isolation Tests
# =============================================================================

def test_sast_scope_isolation_between_functions(tmp_path: Path):
    """Verify variables defined in one function do not leak into another function."""
    target = tmp_path / "scope_isolation.py"
    target.write_text("""
from fastapi.responses import HTMLResponse

def safe_fn():
    import html
    # 'data' in safe_fn is safely escaped
    data = html.escape("<script>alert(1)</script>")
    return HTMLResponse(f"<div>{data}</div>")

def vulnerable_fn(untrusted: str):
    # 'data' in vulnerable_fn is untrusted and unescaped
    data = untrusted
    return HTMLResponse(f"<div>{data}</div>")
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    # Only vulnerable_fn should have an XSS finding; safe_fn must not leak or be contaminated
    assert len(xss) == 1
    assert xss[0].location.line_start > 10


def test_sast_nested_scope_isolation(tmp_path: Path):
    """Verify nested inner function scope does not overwrite outer function variable."""
    target = tmp_path / "nested_scope.py"
    target.write_text("""
from fastapi.responses import HTMLResponse

def outer_fn(user_input: str):
    content = user_input  # unescaped in outer
    
    def inner_helper():
        content = "<b>static safe</b>"  # static in inner
        return HTMLResponse(content)
        
    return HTMLResponse(f"<div>{content}</div>")  # outer content remains unescaped
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) >= 1


# =============================================================================
# Phase 2.2: FIX 1 — BOLA Public Visibility Evidence Tests
# =============================================================================

def test_sast_011_active_invoice_without_ownership_flagged(tmp_path: Path):
    """Verify is_active=True does not suppress BOLA/IDOR on an active invoice without ownership check."""
    target = tmp_path / "bola_active_invoice.py"
    target.write_text("""
from fastapi import APIRouter

router = APIRouter()

@router.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, db):
    # Active status is not public visibility! Must be flagged as IDOR.
    return db.query(Invoice).filter_by(id=invoice_id, is_active=True).first()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    bola = [f for f in findings if f.rule_id == "SAST-011"]
    assert len(bola) == 1
    assert "invoice_id" in bola[0].description


def test_sast_011_active_user_profile_without_ownership_flagged(tmp_path: Path):
    """Verify is_active=True does not suppress BOLA/IDOR on an active user profile."""
    target = tmp_path / "bola_active_user.py"
    target.write_text("""
from fastapi import APIRouter

router = APIRouter()

@router.get("/users/{user_id}/profile")
def get_user_profile(user_id: int, db):
    # Active user account is not a public resource!
    return db.query(UserProfile).filter_by(id=user_id, is_active=True).first()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    bola = [f for f in findings if f.rule_id == "SAST-011"]
    assert len(bola) == 1


def test_sast_011_published_private_resource_without_access_control_flagged(tmp_path: Path):
    """Verify status='published' or published=True does not make private reports/documents public."""
    target = tmp_path / "bola_published_report.py"
    target.write_text("""
from fastapi import APIRouter

router = APIRouter()

@router.get("/reports/{report_id}")
def get_private_report(report_id: int, db):
    # Internal private report with published status must NOT be classified as public!
    return db.query(Report).filter_by(id=report_id, published=True).first()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    bola = [f for f in findings if f.rule_id == "SAST-011"]
    assert len(bola) == 1


# =============================================================================
# Phase 2.2: FIX 2 — Path Traversal Containment Tests
# =============================================================================

def test_sast_015_sanitized_filename_with_unsafe_directory_detected(tmp_path: Path):
    """Verify secure_filename() joined to an untrusted/unsafe directory is flagged as path traversal."""
    target = tmp_path / "traversal_unsafe_dir.py"
    target.write_text("""
import os
from werkzeug.utils import secure_filename

def read_user_file(untrusted_dir: str, filename: str):
    # Even though filename is sanitized, untrusted_dir is unvalidated!
    clean = secure_filename(filename)
    path = os.path.join(untrusted_dir, clean)
    with open(path, "r") as f:
        return f.read()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    traversal = [f for f in findings if f.rule_id == "SAST-015"]
    assert len(traversal) == 1
    assert "Path Traversal" in traversal[0].title


def test_sast_015_basename_used_without_final_containment_detected(tmp_path: Path):
    """Verify os.path.basename() used alone without trusted directory containment is flagged."""
    target = tmp_path / "traversal_basename_alone.py"
    target.write_text("""
import os

def read_file(filename: str):
    # Basename alone without trusted base directory containment is insecure
    clean = os.path.basename(filename)
    with open(clean, "r") as f:
        return f.read()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    traversal = [f for f in findings if f.rule_id == "SAST-015"]
    assert len(traversal) == 1


def test_sast_015_safe_join_result_not_used_detected(tmp_path: Path):
    """Verify safe_join is only safe when its return value is actually the opened target."""
    target = tmp_path / "traversal_safe_join_unused.py"
    target.write_text("""
import os
from werkzeug.security import safe_join

BASE_DIR = "/var/app/uploads"

def download_file(filename: str, untrusted_path: str):
    # safe_join is called, but its result is NOT what is opened!
    safe_target = safe_join(BASE_DIR, filename)
    with open(untrusted_path, "r") as f:
        return f.read()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    traversal = [f for f in findings if f.rule_id == "SAST-015"]
    assert len(traversal) == 1


def test_sast_015_symlink_unresolved_traversal_behavior(tmp_path: Path):
    """Verify non-canonical uncontained paths are detected, contrasting with canonical resolve().is_relative_to()."""
    target = tmp_path / "traversal_symlink.py"
    target.write_text("""
import os
from pathlib import Path

BASE_DIR = Path("/var/app/uploads")

def read_symlink_vulnerable(filename: str):
    # Without .resolve(), a symlink inside uploads pointing to /etc/passwd escapes directory
    target = BASE_DIR / filename
    with open(target, "r") as f:
        return f.read()
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    traversal = [f for f in findings if f.rule_id == "SAST-015"]
    assert len(traversal) == 1


# =============================================================================
# Phase 2.2: FIX 3 — Context-Sensitive XSS Escaping Tests
# =============================================================================

def test_sast_016_bleach_clean_in_html_body_safe(tmp_path: Path):
    """Verify bleach.clean() is recognized as safe in ordinary HTML body markup."""
    target = tmp_path / "xss_bleach_body.py"
    target.write_text("""
import bleach
from fastapi.responses import HTMLResponse

def render_article(user_content: str):
    # bleach.clean is a verified HTML body sanitizer
    cleaned = bleach.clean(user_content)
    return HTMLResponse(f"<div>{cleaned}</div>")
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 0


def test_sast_016_bleach_clean_in_javascript_detected(tmp_path: Path):
    """Verify bleach.clean() is flagged when used in JavaScript context (bleach does not escape JS quotes)."""
    target = tmp_path / "xss_bleach_js.py"
    target.write_text("""
import bleach
from fastapi.responses import HTMLResponse

def render_script(user_content: str):
    # bleach.clean does not escape JS string quotes or syntax!
    cleaned = bleach.clean(user_content)
    return HTMLResponse(f"<script>var postContent = '{cleaned}';</script>")
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 1
    assert "JavaScript" in xss[0].description


def test_sast_016_xml_escape_in_quoted_attribute_detected(tmp_path: Path):
    """Verify xml.sax.saxutils.escape() is flagged in HTML attribute context without quote entities."""
    target = tmp_path / "xss_xml_attribute.py"
    target.write_text("""
import xml.sax.saxutils
from fastapi.responses import HTMLResponse

def render_input_tag(user_name: str):
    # xml.sax.saxutils.escape only escapes &, <, > by default -- not quotes!
    escaped = xml.sax.saxutils.escape(user_name)
    return HTMLResponse(f"<input type='text' name='username' value='{escaped}'>")
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 1
    assert "attribute" in xss[0].description.lower()


def test_sast_016_html_escape_in_event_handler_detected(tmp_path: Path):
    """Verify html.escape() is flagged inside inline event handlers (browser unescapes before execution)."""
    target = tmp_path / "xss_event_handler.py"
    target.write_text("""
import html
from fastapi.responses import HTMLResponse

def render_button(action_name: str):
    escaped = html.escape(action_name)
    # Browsers unescape HTML entities in event handler attributes before executing JS!
    return HTMLResponse(f"<button onclick='executeAction(\\"{escaped}\\")'>Run</button>")
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 1
    assert "event handler" in xss[0].description.lower()


def test_sast_016_html_escape_in_javascript_url_detected(tmp_path: Path):
    """Verify html.escape() is flagged inside a javascript: URL (HTML escaping != URL validation)."""
    target = tmp_path / "xss_js_url_scheme.py"
    target.write_text("""
import html
from fastapi.responses import HTMLResponse

def render_nav_link(user_target: str):
    escaped = html.escape(user_target)
    # HTML escaping does not neutralize javascript: URL execution
    return HTMLResponse(f"<a href=\\"javascript:{escaped}\\">Navigate</a>")
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 1
    assert "URL" in xss[0].description


def test_sast_016_properly_escaped_ordinary_html_output(tmp_path: Path):
    """Verify html.escape() in normal HTML body markup is completely safe and not flagged."""
    target = tmp_path / "xss_safe_body.py"
    target.write_text("""
import html
from fastapi.responses import HTMLResponse

def render_welcome(user_name: str):
    escaped = html.escape(user_name)
    return HTMLResponse(f"<p>Welcome to your dashboard, {escaped}!</p>")
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(target, tmp_path)
    xss = [f for f in findings if f.rule_id == "SAST-016"]
    assert len(xss) == 0


