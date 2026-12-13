"""Service Desk Ticket Router — Single-file Flask application for xMatters & Zoom."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import sys
import time
import zipfile
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from xml.sax.saxutils import escape as xml_escape

import defusedxml.ElementTree as SafeET
import requests
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import (
    Blueprint,
    Flask,
    Response,
    abort,
    current_app,
    flash,
    g,
    has_request_context,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - optional in minimal runtimes
    load_dotenv = None

try:
    import openpyxl  # type: ignore
except ImportError:  # pragma: no cover - fallback OOXML engine used when openpyxl is absent
    openpyxl = None


# =============================================================================
# 1. CONSTANTS & DOMAIN DEFINITIONS
# =============================================================================

BASE_DIR = Path(__file__).resolve().parent

SERVICE_TEAMS = [
    {
        "slug": "windows",
        "name": "Windows",
        "code": "WIN",
        "summary": "Active Directory, Windows Server OS, GPO, and endpoint infrastructure.",
    },
    {
        "slug": "cloudops",
        "name": "CloudOps",
        "code": "CLD",
        "summary": "Cloud accounts, Kubernetes clusters, IaC pipelines, and cloud IAM.",
    },
    {
        "slug": "network",
        "name": "Network",
        "code": "NET",
        "summary": "Core routing, switching, firewalls, VPNs, DNS, and load balancers.",
    },
    {
        "slug": "storage-backup",
        "name": "Storage & Backup",
        "code": "STG",
        "summary": "SAN/NAS arrays, object storage, snapshots, and disaster recovery backups.",
    },
    {
        "slug": "linux",
        "name": "Linux",
        "code": "LNX",
        "summary": "RHEL/Ubuntu compute fleets, kernel patching, systemd, and automation.",
    },
    {
        "slug": "databases",
        "name": "Databases",
        "code": "DBS",
        "summary": "PostgreSQL, MySQL, SQL Server, Oracle, replication, and tuning.",
    },
    {
        "slug": "middleware",
        "name": "Middleware",
        "code": "MDW",
        "summary": "Application servers, message brokers, API gateways, and JVM runtimes.",
    },
    {
        "slug": "control-m",
        "name": "Control-M",
        "code": "CTM",
        "summary": "Batch job scheduling, workload automation, and SLA job dependencies.",
    },
    {
        "slug": "db2",
        "name": "DB2",
        "code": "DB2",
        "summary": "IBM Db2 LUW/z/OS instances, tablespaces, logs, and HADR clusters.",
    },
    {
        "slug": "noc",
        "name": "NOC",
        "code": "NOC",
        "summary": "24/7 event triage, major incident coordination, and cross-team escalation.",
    },
]

TEAM_BY_SLUG = {team["slug"]: team for team in SERVICE_TEAMS}
TEAM_BY_NAME_LOWER = {team["name"].lower(): team for team in SERVICE_TEAMS}
VALID_TEAM_SLUGS = tuple(team["slug"] for team in SERVICE_TEAMS)

ROLE_DEFINITIONS = {
    "viewer": {
        "label": "Viewer (Read-Only)",
        "can_view_assigned": True,
        "can_edit_tickets": False,
        "can_use_zoom": False,
        "can_admin": False,
        "description": "Can sign in and view tickets for authorized teams; cannot edit tickets.",
    },
    "operator": {
        "label": "Operator",
        "can_view_assigned": True,
        "can_edit_tickets": True,
        "can_use_zoom": True,
        "can_admin": False,
        "description": "Can view and update tickets, assignees, and Zoom actions for authorized teams.",
    },
    "team_lead": {
        "label": "Team Lead",
        "can_view_assigned": True,
        "can_edit_tickets": True,
        "can_use_zoom": True,
        "can_admin": False,
        "description": "Can manage tickets, escalate/transfer across teams, and trigger Zoom bridges.",
    },
    "admin": {
        "label": "Administrator",
        "can_view_assigned": True,
        "can_edit_tickets": True,
        "can_use_zoom": True,
        "can_admin": True,
        "description": "Full administrative access across all teams, Excel imports, routing, and audit logs.",
    },
}

VALID_ROLES = tuple(ROLE_DEFINITIONS.keys())
EDIT_ROLES = frozenset(role for role, meta in ROLE_DEFINITIONS.items() if meta["can_edit_tickets"])
VALID_USER_STATUSES = ("active", "inactive")

TICKET_STATUSES = [
    {"value": "New", "marker": "●", "css": "status-new"},
    {"value": "Open", "marker": "○", "css": "status-open"},
    {"value": "In Progress", "marker": "◐", "css": "status-progress"},
    {"value": "Pending", "marker": "⏸", "css": "status-pending"},
    {"value": "Resolved", "marker": "✓", "css": "status-resolved"},
    {"value": "Closed", "marker": "■", "css": "status-closed"},
]
VALID_TICKET_STATUSES = tuple(item["value"] for item in TICKET_STATUSES)
STATUS_META = {item["value"]: item for item in TICKET_STATUSES}

TICKET_PRIORITIES = [
    {"value": "Critical", "marker": "P1 [!!]", "css": "priority-critical"},
    {"value": "High", "marker": "P2 [!]", "css": "priority-high"},
    {"value": "Medium", "marker": "P3 [=]", "css": "priority-medium"},
    {"value": "Low", "marker": "P4 [-]", "css": "priority-low"},
]
VALID_TICKET_PRIORITIES = tuple(item["value"] for item in TICKET_PRIORITIES)
PRIORITY_META = {item["value"]: item for item in TICKET_PRIORITIES}

VALID_SOURCE_SYSTEMS = ("xMatters", "Zoom", "Manual")
ROUTING_FIELDS = ("service", "title", "description", "category", "priority", "source")
ROUTING_OPERATORS = ("contains", "equals", "starts_with", "regex")

EXCEL_REQUIRED_COLUMNS = (
    "username",
    "email",
    "full_name",
    "role",
    "teams",
    "status",
    "password_hash",
)


# =============================================================================
# 2. CONFIGURATION
# =============================================================================

def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _as_int(value: str | None, default: int) -> int:
    if value is None or not value.strip():
        return default
    try:
        return int(value.strip())
    except ValueError:
        return default


def load_config(overrides: dict | None = None) -> dict:
    """Load application configuration from environment variables and optional overrides."""
    if load_dotenv is not None:
        env_file = BASE_DIR / ".env"
        if env_file.exists():
            load_dotenv(env_file, override=False)

    secret_key = os.environ.get("FLASK_SECRET_KEY", "").strip()
    is_ephemeral_secret = False
    if not secret_key or secret_key.startswith("replace-with-"):
        secret_key = secrets.token_hex(32)
        is_ephemeral_secret = True

    session_minutes = max(1, _as_int(os.environ.get("SESSION_LIFETIME_MINUTES"), 30))

    db_path = Path(os.environ.get("DATABASE_PATH", "instance/servicedesk.db"))
    if not db_path.is_absolute():
        db_path = BASE_DIR / db_path

    managed_wb_path = Path(os.environ.get("MANAGED_WORKBOOK_PATH", "instance/authorized_users.xlsx"))
    if not managed_wb_path.is_absolute():
        managed_wb_path = BASE_DIR / managed_wb_path

    initial_wb_path = Path(os.environ.get("INITIAL_WORKBOOK_PATH", "data/sample_authorized_users.xlsx"))
    if not initial_wb_path.is_absolute():
        initial_wb_path = BASE_DIR / initial_wb_path

    config = {
        "SECRET_KEY": secret_key,
        "EPHEMERAL_SECRET_KEY": is_ephemeral_secret,
        "DATABASE_PATH": str(db_path),
        "MANAGED_WORKBOOK_PATH": str(managed_wb_path),
        "INITIAL_WORKBOOK_PATH": str(initial_wb_path),
        "PERMANENT_SESSION_LIFETIME": timedelta(minutes=session_minutes),
        "SESSION_LIFETIME_MINUTES": session_minutes,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "SESSION_COOKIE_SECURE": _as_bool(os.environ.get("SESSION_COOKIE_SECURE"), False),
        "MAX_CONTENT_LENGTH": max(1024 * 1024, _as_int(os.environ.get("MAX_UPLOAD_BYTES"), 5 * 1024 * 1024)),
        "LOGIN_MAX_ATTEMPTS": max(1, _as_int(os.environ.get("LOGIN_MAX_ATTEMPTS"), 5)),
        "LOGIN_LOCKOUT_SECONDS": max(10, _as_int(os.environ.get("LOGIN_LOCKOUT_SECONDS"), 300)),
        "SSO_TRUSTED_HEADER_ENABLED": _as_bool(os.environ.get("SSO_TRUSTED_HEADER_ENABLED"), False),
        "SSO_TRUSTED_HEADER_NAME": os.environ.get("SSO_TRUSTED_HEADER_NAME", "X-Forwarded-User").strip(),
        "XMATTERS_BASE_URL": os.environ.get("XMATTERS_BASE_URL", "").strip().rstrip("/"),
        "XMATTERS_API_KEY": os.environ.get("XMATTERS_API_KEY", "").strip(),
        "XMATTERS_USERNAME": os.environ.get("XMATTERS_USERNAME", "").strip(),
        "XMATTERS_PASSWORD": os.environ.get("XMATTERS_PASSWORD", "").strip(),
        "XMATTERS_WEBHOOK_SECRET": os.environ.get("XMATTERS_WEBHOOK_SECRET", "").strip(),
        "XMATTERS_TIMEOUT_SECONDS": max(2, _as_int(os.environ.get("XMATTERS_TIMEOUT_SECONDS"), 10)),
        "ZOOM_ACCOUNT_ID": os.environ.get("ZOOM_ACCOUNT_ID", "").strip(),
        "ZOOM_CLIENT_ID": os.environ.get("ZOOM_CLIENT_ID", "").strip(),
        "ZOOM_CLIENT_SECRET": os.environ.get("ZOOM_CLIENT_SECRET", "").strip(),
        "ZOOM_WEBHOOK_SECRET_TOKEN": os.environ.get("ZOOM_WEBHOOK_SECRET_TOKEN", "").strip(),
        "ZOOM_DEFAULT_HOST_USER": os.environ.get("ZOOM_DEFAULT_HOST_USER", "").strip(),
        "ZOOM_DEFAULT_CHANNEL_ID": os.environ.get("ZOOM_DEFAULT_CHANNEL_ID", "").strip(),
        "ZOOM_TIMEOUT_SECONDS": max(2, _as_int(os.environ.get("ZOOM_TIMEOUT_SECONDS"), 10)),
        "TESTING": False,
        "SEED_SAMPLE_DATA": True,
    }
    if overrides:
        config.update(overrides)
    return config


# =============================================================================
# 3. DATABASE SCHEMA, CONNECTION & INITIAL SEEDING
# =============================================================================

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    password_hash TEXT NOT NULL DEFAULT '',
    session_version INTEGER NOT NULL DEFAULT 1,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_teams (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    team_slug TEXT NOT NULL,
    PRIMARY KEY (user_id, team_slug)
);

CREATE TABLE IF NOT EXISTS tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_key TEXT NOT NULL UNIQUE,
    external_event_id TEXT UNIQUE NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    source_system TEXT NOT NULL,
    priority TEXT NOT NULL,
    status TEXT NOT NULL,
    team_slug TEXT NOT NULL,
    assigned_to_user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    zoom_meeting_id TEXT NULL,
    zoom_join_url TEXT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tickets_team_status ON tickets (team_slug, status);
CREATE INDEX IF NOT EXISTS idx_tickets_external_event ON tickets (external_event_id);

CREATE TABLE IF NOT EXISTS ticket_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    actor_username TEXT NOT NULL,
    action TEXT NOT NULL,
    field_name TEXT NULL,
    old_value TEXT NULL,
    new_value TEXT NULL,
    note TEXT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ticket_history_ticket ON ticket_history (ticket_id, created_at);

CREATE TABLE IF NOT EXISTS routing_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    source_filter TEXT NOT NULL DEFAULT 'ALL',
    match_field TEXT NOT NULL,
    match_operator TEXT NOT NULL,
    match_pattern TEXT NOT NULL,
    target_team_slug TEXT NOT NULL,
    override_priority TEXT NULL,
    priority_order INTEGER NOT NULL DEFAULT 100,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS integration_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    actor_username TEXT NOT NULL,
    target_type TEXT NULL,
    target_id TEXT NULL,
    outcome TEXT NOT NULL,
    ip_address TEXT NULL,
    details TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_event ON audit_logs (event_type);
"""

DEFAULT_ROUTING_RULES = [
    ("Windows AD & Server Events", "ALL", "service", "contains", "windows", "windows", None, 10),
    ("Windows Title Keywords", "ALL", "title", "regex", r"\b(ad|active directory|gpo|iis|winrm|server 20\d{2})\b", "windows", None, 15),
    ("CloudOps & Kubernetes", "ALL", "service", "regex", r"(cloud|aws|azure|gcp|kubernetes|eks|aks|terraform)", "cloudops", None, 20),
    ("Network Routing & Firewall", "ALL", "title", "regex", r"\b(bgp|ospf|firewall|vpn|switch|router|dns|vlan|packet loss)\b", "network", None, 30),
    ("Storage & Backup Arrays", "ALL", "service", "regex", r"(storage|san|nas|netapp|veeam|backup|snapshot|iscsi)", "storage-backup", None, 40),
    ("Linux Fleet & Patching", "ALL", "service", "regex", r"(linux|rhel|ubuntu|centos|systemd|selinux)", "linux", None, 50),
    ("DB2 Mainframe & LUW", "ALL", "title", "regex", r"\b(db2|tablespace|hadr|sqlcode)\b", "db2", None, 55),
    ("General Databases", "ALL", "service", "regex", r"(database|postgres|mysql|mssql|sql server|oracle)", "databases", None, 60),
    ("Middleware & Brokers", "ALL", "service", "regex", r"(middleware|kafka|rabbitmq|websphere|tomcat|jvm|mq)", "middleware", None, 70),
    ("Control-M Batch Jobs", "ALL", "title", "regex", r"(control-m|controlm|batch job|cyclic job|ctm)", "control-m", None, 80),
    ("NOC Major Incident Fallback", "ALL", "priority", "equals", "Critical", "noc", None, 95),
]

DEFAULT_INTEGRATION_SETTINGS = {
    "default_fallback_team": "noc",
    "xmatters_inbound_enabled": "true",
    "zoom_inbound_enabled": "true",
    "zoom_auto_chat_on_critical": "false",
}


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format without microseconds."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def get_db() -> sqlite3.Connection:
    """Return a request-scoped SQLite connection."""
    if "db" not in g:
        db_path = Path(current_app.config["DATABASE_PATH"])
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path), detect_types=sqlite3.PARSE_DECLTYPES)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


def close_db(_exc: Any = None) -> None:
    """Close the request-scoped SQLite connection if open."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


# =============================================================================
# 4. AUDIT LOGGING SERVICE
# =============================================================================

def record_audit_event(
    event_type: str,
    actor_username: str,
    outcome: str,
    details: str,
    target_type: str | None = None,
    target_id: str | None = None,
    db: sqlite3.Connection | None = None,
    commit: bool = True,
) -> None:
    """Persist an immutable audit log entry."""
    conn = db if db is not None else get_db()
    ip_addr = request.remote_addr if has_request_context() else None
    conn.execute(
        """
        INSERT INTO audit_logs (
            event_type, actor_username, target_type, target_id,
            outcome, ip_address, details, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_type,
            actor_username or "anonymous",
            target_type,
            target_id,
            outcome,
            ip_addr,
            details[:2000],
            utc_now_iso(),
        ),
    )
    if commit:
        conn.commit()


def query_audit_logs(
    event_type: str = "",
    outcome: str = "",
    actor: str = "",
    search: str = "",
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[dict], int]:
    """Query audit logs with optional filters and pagination."""
    db = get_db()
    clauses = []
    params: list = []

    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type)
    if outcome:
        clauses.append("outcome = ?")
        params.append(outcome)
    if actor:
        clauses.append("LOWER(actor_username) LIKE ?")
        params.append(f"%{actor.strip().lower()}%")
    if search:
        term = f"%{search.strip().lower()}%"
        clauses.append("(LOWER(details) LIKE ? OR LOWER(COALESCE(target_id, '')) LIKE ?)")
        params.extend([term, term])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    total = db.execute(f"SELECT COUNT(*) FROM audit_logs {where_sql}", params).fetchone()[0]
    rows = db.execute(
        f"""
        SELECT id, event_type, actor_username, target_type, target_id,
               outcome, ip_address, details, created_at
        FROM audit_logs
        {where_sql}
        ORDER BY id DESC
        LIMIT ? OFFSET ?
        """,
        [*params, limit, offset],
    ).fetchall()
    return [dict(row) for row in rows], total


def list_audit_event_types() -> list[str]:
    """Return distinct event types currently present in audit_logs."""
    db = get_db()
    rows = db.execute("SELECT DISTINCT event_type FROM audit_logs ORDER BY event_type ASC").fetchall()
    return [row["event_type"] for row in rows]


# =============================================================================
# 5. SECURITY UTILITIES, PASSWORD HASHING, CSRF & RBAC DECORATORS
# =============================================================================

_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)
_VALID_HASH_PREFIXES = ("$argon2id$", "$argon2i$", "pbkdf2:sha256:")


def hash_password(plaintext: str) -> str:
    """Hash a plaintext password using Argon2id."""
    if not plaintext or len(plaintext) < 8:
        raise ValueError("Password must be at least 8 characters.")
    return _password_hasher.hash(plaintext)


def is_valid_password_hash(value: str) -> bool:
    """Return True if value looks like a supported secure password hash (never plaintext)."""
    if not value:
        return False
    stripped = value.strip()
    if any(ch.isspace() for ch in stripped):
        return False
    return stripped.startswith(_VALID_HASH_PREFIXES) and len(stripped) >= 32


def verify_password(stored_hash: str, plaintext: str) -> bool:
    """Verify a plaintext password against an Argon2id or PBKDF2 hash."""
    if not stored_hash or not plaintext:
        return False
    if stored_hash.startswith("$argon2"):
        try:
            return _password_hasher.verify(stored_hash, plaintext)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False
    if stored_hash.startswith("pbkdf2:sha256:"):
        return check_password_hash(stored_hash, plaintext)
    return False


def generate_csrf_token() -> str:
    """Return the session-scoped CSRF token, creating one if absent."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_token(submitted_token: str | None) -> bool:
    """Constant-time validation of submitted CSRF token against session token."""
    expected = session.get("_csrf_token")
    if not expected or not submitted_token:
        return False
    return hmac.compare_digest(expected, submitted_token)


def is_safe_redirect_url(target: str | None) -> bool:
    """Allow only relative internal paths to prevent open-redirect vulnerabilities."""
    if not target:
        return False
    cleaned = target.strip()
    if not cleaned.startswith("/") or cleaned.startswith("//") or "\\" in cleaned:
        return False
    parsed = urlparse(cleaned)
    return parsed.scheme == "" and parsed.netloc == ""


def get_safe_redirect_target(target: str | None, fallback_endpoint: str = "main.dashboard") -> str:
    """Return validated internal redirect path or safe fallback URL."""
    if is_safe_redirect_url(target):
        return target.strip()
    return url_for(fallback_endpoint)


def can_access_team(user: dict | None, team_slug: str) -> bool:
    """Check whether the user is authorized to view a given team's tickets."""
    if not user or user.get("status") != "active":
        return False
    if team_slug not in TEAM_BY_SLUG:
        return False
    if user.get("role") == "admin":
        return True
    return team_slug in user.get("teams", [])


def can_edit_tickets(user: dict | None) -> bool:
    """Check whether the user's role permits modifying tickets."""
    if not user or user.get("status") != "active":
        return False
    return user.get("role") in EDIT_ROLES


def is_admin(user: dict | None) -> bool:
    """Check whether the user is an active administrator."""
    return bool(user and user.get("status") == "active" and user.get("role") == "admin")


def login_required(view):
    """Require an authenticated active session."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("current_user") is None:
            flash("Please sign in to access this service team.", "warning")
            next_target = request.full_path if request.query_string else request.path
            if not is_safe_redirect_url(next_target):
                next_target = url_for("main.dashboard")
            return redirect(url_for("auth.login", next=next_target))
        return view(*args, **kwargs)

    return wrapped


def team_access_required(view):
    """Require authenticated access AND membership for the route's team_slug."""

    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        team_slug = kwargs.get("team_slug")
        if not team_slug or team_slug not in TEAM_BY_SLUG:
            abort(404)
        user = g.current_user
        if not can_access_team(user, team_slug):
            record_audit_event(
                event_type="access_denied",
                actor_username=user["username"],
                target_type="team",
                target_id=team_slug,
                outcome="denied",
                details=f"Unauthorized access attempt to team '{team_slug}'.",
            )
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def edit_permission_required(view):
    """Require a role allowed to edit tickets (operator, team_lead, admin)."""

    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        user = g.current_user
        if not can_edit_tickets(user):
            record_audit_event(
                event_type="access_denied",
                actor_username=user["username"],
                target_type="ticket_edit",
                target_id=str(kwargs.get("ticket_id", "")),
                outcome="denied",
                details=f"Read-only role '{user['role']}' attempted a write action.",
            )
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    """Require an active administrator account."""

    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        user = g.current_user
        if not is_admin(user):
            record_audit_event(
                event_type="access_denied",
                actor_username=user["username"],
                target_type="admin_area",
                target_id=request.path,
                outcome="denied",
                details=f"Non-admin role '{user['role']}' attempted to access '{request.path}'.",
            )
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def sanitize_excel_cell(value: str) -> str:
    """Neutralize spreadsheet formula injection when exporting text cells."""
    if value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def apply_security_headers(response: Response) -> Response:
    """Attach defensive HTTP security headers to every response."""
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self'; img-src 'self' data:; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'self'",
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    if (
        g.get("current_user") is not None
        or request.path == "/"
        or request.path.startswith("/admin")
        or request.path == "/login"
    ):
        response.headers.setdefault("Cache-Control", "no-store, no-cache, must-revalidate")
    if current_app.config.get("SESSION_COOKIE_SECURE"):
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


# =============================================================================
# 6. AUTHENTICATION & SESSION SERVICE
# =============================================================================

def _attach_teams(db: sqlite3.Connection, user_row) -> dict | None:
    if user_row is None:
        return None
    user = dict(user_row)
    team_rows = db.execute(
        "SELECT team_slug FROM user_teams WHERE user_id = ? ORDER BY team_slug ASC",
        (user["id"],),
    ).fetchall()
    user["teams"] = [r["team_slug"] for r in team_rows]
    user["team_names"] = [TEAM_BY_SLUG[s]["name"] for s in user["teams"] if s in TEAM_BY_SLUG]
    return user


def get_user_by_id(user_id: int) -> dict | None:
    db = get_db()
    row = db.execute(
        """
        SELECT id, username, email, full_name, role, status, password_hash,
               session_version, failed_login_attempts, locked_until, created_at, updated_at
        FROM users WHERE id = ?
        """,
        (user_id,),
    ).fetchone()
    return _attach_teams(db, row)


def get_user_by_username(username: str) -> dict | None:
    db = get_db()
    row = db.execute(
        """
        SELECT id, username, email, full_name, role, status, password_hash,
               session_version, failed_login_attempts, locked_until, created_at, updated_at
        FROM users WHERE LOWER(username) = LOWER(?)
        """,
        (username.strip(),),
    ).fetchone()
    return _attach_teams(db, row)


def list_users_with_teams() -> list[dict]:
    """Return all users with their team memberships (excluding password hashes)."""
    db = get_db()
    rows = db.execute(
        """
        SELECT id, username, email, full_name, role, status,
               session_version, failed_login_attempts, locked_until, created_at, updated_at
        FROM users
        ORDER BY username ASC
        """
    ).fetchall()
    team_map: dict[int, list[str]] = {}
    for tr in db.execute("SELECT user_id, team_slug FROM user_teams ORDER BY team_slug ASC").fetchall():
        team_map.setdefault(tr["user_id"], []).append(tr["team_slug"])
    result = []
    for row in rows:
        item = dict(row)
        item["teams"] = team_map.get(item["id"], [])
        item["team_names"] = [TEAM_BY_SLUG[s]["name"] for s in item["teams"] if s in TEAM_BY_SLUG]
        result.append(item)
    return result


def list_active_team_members(team_slug: str) -> list[dict]:
    """Return active users authorized for a team (members plus active admins)."""
    db = get_db()
    rows = db.execute(
        """
        SELECT DISTINCT u.id, u.username, u.full_name, u.role
        FROM users u
        LEFT JOIN user_teams ut ON ut.user_id = u.id
        WHERE u.status = 'active'
          AND (ut.team_slug = ? OR u.role = 'admin')
        ORDER BY u.full_name ASC
        """,
        (team_slug,),
    ).fetchall()
    return [dict(r) for r in rows]


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        return None


def authenticate_user(username: str, password: str) -> tuple[dict | None, str | None]:
    """Verify credentials, enforce lockout/status, and audit the sign-in outcome."""
    cleaned_username = (username or "").strip().lower()
    if not cleaned_username or not password:
        return None, "Username and password are required."

    db = get_db()
    user = get_user_by_username(cleaned_username)
    if user is None:
        record_audit_event(
            event_type="login_failure",
            actor_username=cleaned_username,
            target_type="user",
            target_id=cleaned_username,
            outcome="failure",
            details="Sign-in failed: unknown username.",
        )
        return None, "Invalid username or password."

    if user["status"] != "active":
        record_audit_event(
            event_type="login_failure",
            actor_username=user["username"],
            target_type="user",
            target_id=str(user["id"]),
            outcome="denied",
            details="Sign-in blocked: account is inactive.",
        )
        return None, "Account is inactive. Contact an administrator."

    now_dt = datetime.now(timezone.utc)
    locked_until = _parse_iso(user.get("locked_until"))
    if locked_until and locked_until > now_dt:
        record_audit_event(
            event_type="login_failure",
            actor_username=user["username"],
            target_type="user",
            target_id=str(user["id"]),
            outcome="denied",
            details="Sign-in blocked: temporary lockout active due to repeated failed attempts.",
        )
        return None, "Account is temporarily locked due to repeated failed sign-ins. Try again later."

    if not user.get("password_hash"):
        record_audit_event(
            event_type="login_failure",
            actor_username=user["username"],
            target_type="user",
            target_id=str(user["id"]),
            outcome="failure",
            details="Sign-in failed: local password not configured (SSO-only account).",
        )
        return None, "Local password sign-in is not enabled for this account. Use organization SSO."

    if not verify_password(user["password_hash"], password):
        attempts = (user.get("failed_login_attempts") or 0) + 1
        max_attempts = current_app.config["LOGIN_MAX_ATTEMPTS"]
        lock_seconds = current_app.config["LOGIN_LOCKOUT_SECONDS"]
        new_locked_until = None
        if attempts >= max_attempts:
            new_locked_until = (now_dt + timedelta(seconds=lock_seconds)).replace(microsecond=0).isoformat()
        db.execute(
            """
            UPDATE users
            SET failed_login_attempts = ?, locked_until = ?, updated_at = ?
            WHERE id = ?
            """,
            (attempts, new_locked_until, utc_now_iso(), user["id"]),
        )
        db.commit()
        record_audit_event(
            event_type="login_failure",
            actor_username=user["username"],
            target_type="user",
            target_id=str(user["id"]),
            outcome="failure",
            details=f"Sign-in failed: invalid password (attempt {attempts}/{max_attempts}).",
        )
        if new_locked_until:
            return None, "Too many failed sign-in attempts. Account temporarily locked."
        return None, "Invalid username or password."

    db.execute(
        """
        UPDATE users
        SET failed_login_attempts = 0, locked_until = NULL, updated_at = ?
        WHERE id = ?
        """,
        (utc_now_iso(), user["id"]),
    )
    db.commit()
    record_audit_event(
        event_type="login_success",
        actor_username=user["username"],
        target_type="user",
        target_id=str(user["id"]),
        outcome="success",
        details="User signed in via local credentials.",
    )
    return user, None


def establish_user_session(user: dict) -> None:
    """Create a fresh authenticated session (rotating CSRF token to prevent session fixation)."""
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["session_version"] = user["session_version"]
    session["last_activity_ts"] = int(time.time())


def clear_user_session(reason: str = "logout") -> None:
    """Clear the current user session and record an audit event."""
    current = g.get("current_user")
    if current is not None:
        record_audit_event(
            event_type=reason,
            actor_username=current["username"],
            target_type="user",
            target_id=str(current["id"]),
            outcome="success",
            details=f"Session terminated ({reason}).",
        )
    session.clear()
    g.current_user = None


def load_authenticated_user() -> dict | None:
    """Resolve and validate the current request's user from session or trusted SSO header."""
    g.current_user = None
    g.session_expired_notice = False

    user_id = session.get("user_id")
    if user_id is not None:
        now_ts = int(time.time())
        last_ts = session.get("last_activity_ts", 0)
        max_idle = current_app.config["SESSION_LIFETIME_MINUTES"] * 60

        user = get_user_by_id(int(user_id))
        if not user or user["status"] != "active":
            session.clear()
            return None

        if session.get("session_version") != user["session_version"]:
            session.clear()
            return None

        if now_ts - int(last_ts) > max_idle:
            record_audit_event(
                event_type="session_expired",
                actor_username=user["username"],
                target_type="user",
                target_id=str(user["id"]),
                outcome="success",
                details="Session expired due to inactivity timeout.",
            )
            session.clear()
            g.session_expired_notice = True
            return None

        session["last_activity_ts"] = now_ts
        user.pop("password_hash", None)
        g.current_user = user
        return user

    if current_app.config.get("SSO_TRUSTED_HEADER_ENABLED"):
        header_name = current_app.config.get("SSO_TRUSTED_HEADER_NAME", "X-Forwarded-User")
        sso_user = (request.headers.get(header_name) or "").strip().lower()
        if sso_user:
            user = get_user_by_username(sso_user)
            if user and user["status"] == "active":
                establish_user_session(user)
                record_audit_event(
                    event_type="login_success",
                    actor_username=user["username"],
                    target_type="user",
                    target_id=str(user["id"]),
                    outcome="success",
                    details=f"User signed in via trusted SSO header '{header_name}'.",
                )
                user.pop("password_hash", None)
                g.current_user = user
                return user

    return None


def update_user_admin(
    user_id: int,
    full_name: str,
    email: str,
    role: str,
    status: str,
    teams: list[str],
    actor_username: str,
) -> tuple[bool, str]:
    """Update a user's profile, role, status, and team memberships with validation and audit."""
    db = get_db()
    existing = get_user_by_id(user_id)
    if not existing:
        return False, "User not found."

    cleaned_name = (full_name or "").strip()
    cleaned_email = (email or "").strip().lower()
    if not cleaned_name:
        return False, "Full name is required."
    if "@" not in cleaned_email or "." not in cleaned_email.split("@")[-1]:
        return False, "A valid email address is required."
    if role not in VALID_ROLES:
        return False, "Invalid role selected."
    if status not in VALID_USER_STATUSES:
        return False, "Invalid account status."

    valid_teams = sorted({t for t in teams if t in TEAM_BY_SLUG})
    if role != "admin" and not valid_teams:
        return False, "Non-admin users must belong to at least one authorized team."

    dup_email = db.execute(
        "SELECT id FROM users WHERE LOWER(email) = LOWER(?) AND id != ?",
        (cleaned_email, user_id),
    ).fetchone()
    if dup_email:
        return False, "Another user already uses that email address."

    bump_session = (
        existing["role"] != role
        or existing["status"] != status
        or sorted(existing["teams"]) != valid_teams
    )
    new_session_ver = existing["session_version"] + (1 if bump_session else 0)

    db.execute(
        """
        UPDATE users
        SET full_name = ?, email = ?, role = ?, status = ?, session_version = ?, updated_at = ?
        WHERE id = ?
        """,
        (cleaned_name, cleaned_email, role, status, new_session_ver, utc_now_iso(), user_id),
    )
    db.execute("DELETE FROM user_teams WHERE user_id = ?", (user_id,))
    for slug in valid_teams:
        db.execute(
            "INSERT INTO user_teams (user_id, team_slug) VALUES (?, ?)",
            (user_id, slug),
        )

    changes = []
    if existing["full_name"] != cleaned_name:
        changes.append(f"full_name: '{existing['full_name']}' -> '{cleaned_name}'")
    if existing["email"] != cleaned_email:
        changes.append(f"email: '{existing['email']}' -> '{cleaned_email}'")
    if existing["role"] != role:
        changes.append(f"role: '{existing['role']}' -> '{role}'")
    if existing["status"] != status:
        changes.append(f"status: '{existing['status']}' -> '{status}'")
    if sorted(existing["teams"]) != valid_teams:
        changes.append(f"teams: [{', '.join(existing['teams'])}] -> [{', '.join(valid_teams)}]")

    record_audit_event(
        event_type="user_updated",
        actor_username=actor_username,
        target_type="user",
        target_id=existing["username"],
        outcome="success",
        details="; ".join(changes) if changes else "User record saved without field changes.",
        db=db,
        commit=False,
    )
    db.commit()
    return True, "User updated successfully."


# =============================================================================
# 7. EXCEL (.XLSX) IMPORT/EXPORT & VALIDATION SERVICE
# =============================================================================

MAX_UNCOMPRESSED_XML_BYTES = 15 * 1024 * 1024
MAX_IMPORT_ROWS = 5000

_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]$")
_EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")
_CELL_REF_RE = re.compile(r"^([A-Z]+)(\d+)$")


def _col_letters_to_index(letters: str) -> int:
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _index_to_col_letters(idx: int) -> str:
    letters = []
    n = idx + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        letters.append(chr(65 + rem))
    return "".join(reversed(letters))


def _read_zip_member_bounded(zf: zipfile.ZipFile, member_name: str) -> bytes:
    info = zf.getinfo(member_name)
    if info.file_size > MAX_UNCOMPRESSED_XML_BYTES:
        raise ValueError("Excel XML component exceeds maximum allowed uncompressed size.")
    data = zf.read(member_name)
    if len(data) > MAX_UNCOMPRESSED_XML_BYTES:
        raise ValueError("Excel XML component exceeds maximum allowed uncompressed size.")
    return data


def _read_xlsx_rows_fallback(raw_bytes: bytes) -> list[list[str]]:
    """Parse first worksheet rows from an .xlsx archive safely using defusedxml."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except zipfile.BadZipFile as exc:
        raise ValueError("Uploaded file is not a valid .xlsx Excel archive.") from exc

    with zf:
        names = set(zf.namelist())
        if "xl/workbook.xml" not in names:
            raise ValueError("Invalid .xlsx structure: missing xl/workbook.xml.")

        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = SafeET.fromstring(_read_zip_member_bounded(zf, "xl/sharedStrings.xml"))
            for si in ss_root.iter():
                if si.tag.endswith("}si") or si.tag == "si":
                    parts = [
                        t.text or ""
                        for t in si.iter()
                        if t.tag.endswith("}t") or t.tag == "t"
                    ]
                    shared_strings.append("".join(parts))

        sheet_candidates = sorted(
            n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
        )
        if not sheet_candidates:
            raise ValueError("Invalid .xlsx structure: no worksheet found.")
        target_sheet = "xl/worksheets/sheet1.xml" if "xl/worksheets/sheet1.xml" in names else sheet_candidates[0]

        ws_root = SafeET.fromstring(_read_zip_member_bounded(zf, target_sheet))
        rows_out: list[list[str]] = []

        for row_el in ws_root.iter():
            if not (row_el.tag.endswith("}row") or row_el.tag == "row"):
                continue
            row_cells: dict[int, str] = {}
            max_col = -1
            for cell in row_el:
                if not (cell.tag.endswith("}c") or cell.tag == "c"):
                    continue
                ref = cell.attrib.get("r", "")
                match = _CELL_REF_RE.match(ref)
                col_idx = _col_letters_to_index(match.group(1)) if match else (max_col + 1)
                max_col = max(max_col, col_idx)
                cell_type = cell.attrib.get("t", "")

                value_text = ""
                if cell_type == "inlineStr":
                    parts = [
                        t.text or ""
                        for t in cell.iter()
                        if t.tag.endswith("}t") or t.tag == "t"
                    ]
                    value_text = "".join(parts)
                else:
                    v_el = next(
                        (child for child in cell if child.tag.endswith("}v") or child.tag == "v"),
                        None,
                    )
                    if v_el is not None and v_el.text is not None:
                        if cell_type == "s":
                            idx = int(v_el.text)
                            value_text = shared_strings[idx] if 0 <= idx < len(shared_strings) else ""
                        else:
                            value_text = v_el.text

                row_cells[col_idx] = value_text.strip()

            if max_col >= 0:
                rows_out.append([row_cells.get(i, "") for i in range(max_col + 1)])
            if len(rows_out) > MAX_IMPORT_ROWS + 1:
                raise ValueError(f"Workbook exceeds maximum supported row count ({MAX_IMPORT_ROWS}).")

        return rows_out


def read_xlsx_rows(raw_bytes: bytes) -> list[list[str]]:
    """Read the primary worksheet rows as trimmed strings."""
    if not raw_bytes or not raw_bytes.startswith(b"PK"):
        raise ValueError("Uploaded file is not a valid .xlsx Excel archive.")

    if openpyxl is not None:  # pragma: no cover - verified when openpyxl is installed
        try:
            wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), read_only=True, data_only=True)
            ws = wb.active
            rows_out: list[list[str]] = []
            for row in ws.iter_rows(values_only=True):
                if len(rows_out) > MAX_IMPORT_ROWS + 1:
                    raise ValueError(f"Workbook exceeds maximum supported row count ({MAX_IMPORT_ROWS}).")
                rows_out.append(["" if v is None else str(v).strip() for v in row])
            wb.close()
            return rows_out
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"Unable to parse Excel workbook: {exc}") from exc

    return _read_xlsx_rows_fallback(raw_bytes)


def _build_sheet_xml(rows: list[list[str]]) -> str:
    lines = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
        "<sheetData>",
    ]
    for r_idx, row in enumerate(rows, start=1):
        lines.append(f'<row r="{r_idx}">')
        for c_idx, val in enumerate(row):
            ref = f"{_index_to_col_letters(c_idx)}{r_idx}"
            escaped = xml_escape(str(val or ""))
            lines.append(
                f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">{escaped}</t></is></c>'
            )
        lines.append("</row>")
    lines.append("</sheetData></worksheet>")
    return "".join(lines)


def build_xlsx_bytes(sheets: list[tuple[str, list[list[str]]]]) -> bytes:
    """Create a valid multi-sheet .xlsx workbook in memory."""
    if openpyxl is not None:  # pragma: no cover - verified when openpyxl is installed
        wb = openpyxl.Workbook()
        default_ws = wb.active
        for idx, (sheet_name, rows) in enumerate(sheets):
            ws = default_ws if idx == 0 else wb.create_sheet(title=sheet_name[:31])
            ws.title = sheet_name[:31]
            for row in rows:
                ws.append([str(c) for c in row])
        buf = io.BytesIO()
        wb.save(buf)
        return buf.getvalue()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        sheet_overrides = []
        workbook_sheets = []
        workbook_rels = []

        for idx, (sheet_name, rows) in enumerate(sheets, start=1):
            safe_title = xml_escape(sheet_name[:31])
            sheet_overrides.append(
                f'<Override PartName="/xl/worksheets/sheet{idx}.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            )
            workbook_sheets.append(f'<sheet name="{safe_title}" sheetId="{idx}" r:id="rId{idx}"/>')
            workbook_rels.append(
                f'<Relationship Id="rId{idx}" '
                'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
                f'Target="worksheets/sheet{idx}.xml"/>'
            )
            zf.writestr(f"xl/worksheets/sheet{idx}.xml", _build_sheet_xml(rows))

        content_types = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            f"{''.join(sheet_overrides)}</Types>"
        )
        root_rels = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="xl/workbook.xml"/>'
            "</Relationships>"
        )
        workbook_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            f"<sheets>{''.join(workbook_sheets)}</sheets></workbook>"
        )
        wb_rels_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f"{''.join(workbook_rels)}</Relationships>"
        )

        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels_xml)

    return buf.getvalue()


def _normalize_teams_cell(raw_teams: str, role: str) -> tuple[list[str], list[str]]:
    """Parse and validate comma-separated team slugs or names."""
    cleaned = (raw_teams or "").strip()
    if role == "admin" and cleaned.upper() in {"ALL", "*"}:
        return [t["slug"] for t in SERVICE_TEAMS], []

    if not cleaned:
        if role == "admin":
            return [t["slug"] for t in SERVICE_TEAMS], []
        return [], ["At least one authorized team must be specified for non-admin roles."]

    tokens = [tok.strip() for tok in re.split(r"[,;]", cleaned) if tok.strip()]
    resolved: list[str] = []
    errors: list[str] = []
    for tok in tokens:
        low = tok.lower()
        if low in TEAM_BY_SLUG:
            resolved.append(low)
        elif low in TEAM_BY_NAME_LOWER:
            resolved.append(TEAM_BY_NAME_LOWER[low]["slug"])
        else:
            errors.append(f"Unknown team '{tok}'.")
    return sorted(set(resolved)), errors


def parse_and_validate_workbook(raw_bytes: bytes, db: sqlite3.Connection) -> dict[str, Any]:
    """Validate an uploaded Excel workbook and compute an explicit change preview."""
    rows = read_xlsx_rows(raw_bytes)
    while rows and all(cell == "" for cell in rows[-1]):
        rows.pop()

    if not rows:
        return {
            "header_errors": ["The uploaded Excel worksheet is empty."],
            "valid_rows": [],
            "rejected_rows": [],
            "summary": {"added": 0, "updated": 0, "unchanged": 0, "rejected": 0},
        }

    raw_headers = [h.strip().lower() for h in rows[0]]
    col_index: dict[str, int] = {}
    for idx, col_name in enumerate(raw_headers):
        if col_name and col_name not in col_index:
            col_index[col_name] = idx

    missing_cols = [c for c in EXCEL_REQUIRED_COLUMNS if c not in col_index]
    if missing_cols:
        return {
            "header_errors": [
                f"Missing required column(s): {', '.join(missing_cols)}. "
                f"Expected columns: {', '.join(EXCEL_REQUIRED_COLUMNS)}."
            ],
            "valid_rows": [],
            "rejected_rows": [],
            "summary": {"added": 0, "updated": 0, "unchanged": 0, "rejected": 0},
        }

    existing_by_username: dict[str, dict] = {}
    existing_by_email: dict[str, str] = {}
    for u in db.execute(
        "SELECT id, username, email, full_name, role, status, password_hash FROM users"
    ).fetchall():
        u_dict = dict(u)
        t_rows = db.execute(
            "SELECT team_slug FROM user_teams WHERE user_id = ? ORDER BY team_slug ASC",
            (u_dict["id"],),
        ).fetchall()
        u_dict["teams"] = [r["team_slug"] for r in t_rows]
        existing_by_username[u_dict["username"].lower()] = u_dict
        existing_by_email[u_dict["email"].lower()] = u_dict["username"].lower()

    seen_usernames: set[str] = set()
    seen_emails: set[str] = set()
    valid_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []
    summary = {"added": 0, "updated": 0, "unchanged": 0, "rejected": 0}

    for row_num, raw_row in enumerate(rows[1:], start=2):
        if all(cell == "" for cell in raw_row):
            continue

        def cell(name: str) -> str:
            idx = col_index[name]
            return raw_row[idx].strip() if idx < len(raw_row) else ""

        username = cell("username").lower()
        email = cell("email").lower()
        full_name = cell("full_name")
        role = cell("role").lower()
        teams_raw = cell("teams")
        status = cell("status").lower()
        password_hash = cell("password_hash")

        row_errors: list[str] = []

        if not _USERNAME_RE.match(username):
            row_errors.append(
                "Invalid username (must be 3-64 lowercase letters/digits, '.', '_', or '-')."
            )
        elif username in seen_usernames:
            row_errors.append(f"Duplicate username '{username}' within workbook.")

        if not _EMAIL_RE.match(email):
            row_errors.append("Invalid email format.")
        elif email in seen_emails:
            row_errors.append(f"Duplicate email '{email}' within workbook.")
        elif email in existing_by_email and existing_by_email[email] != username:
            row_errors.append(
                f"Email '{email}' is already assigned to existing user '{existing_by_email[email]}'."
            )

        if not full_name or len(full_name) > 120:
            row_errors.append("full_name is required and must be <= 120 characters.")

        if role not in VALID_ROLES:
            row_errors.append(f"Invalid role '{role}'. Allowed: {', '.join(VALID_ROLES)}.")

        if status not in VALID_USER_STATUSES:
            row_errors.append(f"Invalid status '{status}'. Allowed: {', '.join(VALID_USER_STATUSES)}.")

        teams, team_errors = _normalize_teams_cell(teams_raw, role)
        row_errors.extend(team_errors)

        if password_hash and not is_valid_password_hash(password_hash):
            row_errors.append(
                "Plaintext or invalid password_hash rejected. Use Argon2id ($argon2id$...) "
                "from `python app.py --hash-password` or leave blank for SSO/existing hash preservation."
            )

        if row_errors:
            rejected_rows.append(
                {
                    "row_num": row_num,
                    "username": username or "(blank)",
                    "email": email or "(blank)",
                    "role": role or "(blank)",
                    "teams": teams_raw or "(blank)",
                    "errors": row_errors,
                }
            )
            summary["rejected"] += 1
            continue

        seen_usernames.add(username)
        seen_emails.add(email)

        existing = existing_by_username.get(username)
        if existing is None:
            action = "add"
            diffs = ["New user"]
            if not password_hash:
                diffs.append("SSO-only (no local password hash)")
            summary["added"] += 1
        else:
            diffs = []
            if existing["email"].lower() != email:
                diffs.append(f"email: {existing['email']} -> {email}")
            if existing["full_name"] != full_name:
                diffs.append(f"full_name: {existing['full_name']} -> {full_name}")
            if existing["role"] != role:
                diffs.append(f"role: {existing['role']} -> {role}")
            if existing["status"] != status:
                diffs.append(f"status: {existing['status']} -> {status}")
            if sorted(existing["teams"]) != teams:
                diffs.append(f"teams: [{', '.join(existing['teams'])}] -> [{', '.join(teams)}]")
            if password_hash and existing["password_hash"] != password_hash:
                diffs.append("password_hash: updated")

            if diffs:
                action = "update"
                summary["updated"] += 1
            else:
                action = "unchanged"
                summary["unchanged"] += 1

        valid_rows.append(
            {
                "row_num": row_num,
                "action": action,
                "username": username,
                "email": email,
                "full_name": full_name,
                "role": role,
                "teams": teams,
                "status": status,
                "password_hash": password_hash,
                "diffs": diffs,
            }
        )

    return {
        "header_errors": [],
        "valid_rows": valid_rows,
        "rejected_rows": rejected_rows,
        "summary": summary,
    }


def apply_workbook_records(
    valid_rows: list[dict[str, Any]],
    db: sqlite3.Connection,
    actor_username: str,
) -> dict[str, int]:
    """Apply validated workbook rows atomically inside the active transaction."""
    now = utc_now_iso()
    counts = {"added": 0, "updated": 0, "unchanged": 0}

    for row in valid_rows:
        existing = db.execute(
            "SELECT id, role, status, password_hash, session_version FROM users WHERE LOWER(username) = LOWER(?)",
            (row["username"],),
        ).fetchone()

        if existing is None:
            cur = db.execute(
                """
                INSERT INTO users (
                    username, email, full_name, role, status, password_hash,
                    session_version, failed_login_attempts, locked_until, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 1, 0, NULL, ?, ?)
                """,
                (
                    row["username"],
                    row["email"],
                    row["full_name"],
                    row["role"],
                    row["status"],
                    row["password_hash"],
                    now,
                    now,
                ),
            )
            user_id = cur.lastrowid
            for slug in row["teams"]:
                db.execute(
                    "INSERT INTO user_teams (user_id, team_slug) VALUES (?, ?)",
                    (user_id, slug),
                )
            counts["added"] += 1
        elif row["action"] == "update":
            new_hash = row["password_hash"] if row["password_hash"] else existing["password_hash"]
            bump_session = (
                existing["role"] != row["role"]
                or existing["status"] != row["status"]
                or bool(row["password_hash"] and row["password_hash"] != existing["password_hash"])
            )
            new_ver = existing["session_version"] + (1 if bump_session else 0)
            db.execute(
                """
                UPDATE users
                SET email = ?, full_name = ?, role = ?, status = ?,
                    password_hash = ?, session_version = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    row["email"],
                    row["full_name"],
                    row["role"],
                    row["status"],
                    new_hash,
                    new_ver,
                    now,
                    existing["id"],
                ),
            )
            db.execute("DELETE FROM user_teams WHERE user_id = ?", (existing["id"],))
            for slug in row["teams"]:
                db.execute(
                    "INSERT INTO user_teams (user_id, team_slug) VALUES (?, ?)",
                    (existing["id"], slug),
                )
            counts["updated"] += 1
        else:
            counts["unchanged"] += 1

    record_audit_event(
        event_type="excel_import_applied",
        actor_username=actor_username,
        target_type="excel_workbook",
        target_id="authorized_users",
        outcome="success",
        details=(
            f"Applied Excel user import: {counts['added']} added, "
            f"{counts['updated']} updated, {counts['unchanged']} unchanged."
        ),
        db=db,
        commit=False,
    )
    db.commit()
    return counts


def export_users_workbook_bytes(
    db: sqlite3.Connection,
    include_hashes: bool = False,
) -> bytes:
    """Export authorized users and reference sheet to an .xlsx workbook."""
    rows: list[list[str]] = [list(EXCEL_REQUIRED_COLUMNS)]
    users = db.execute(
        "SELECT id, username, email, full_name, role, status, password_hash FROM users ORDER BY username ASC"
    ).fetchall()

    for user in users:
        t_rows = db.execute(
            "SELECT team_slug FROM user_teams WHERE user_id = ? ORDER BY team_slug ASC",
            (user["id"],),
        ).fetchall()
        teams_str = ",".join(r["team_slug"] for r in t_rows)
        pw_col = user["password_hash"] if include_hashes else ""
        rows.append(
            [
                sanitize_excel_cell(user["username"]),
                sanitize_excel_cell(user["email"]),
                sanitize_excel_cell(user["full_name"]),
                sanitize_excel_cell(user["role"]),
                sanitize_excel_cell(teams_str),
                sanitize_excel_cell(user["status"]),
                pw_col,
            ]
        )

    ref_rows: list[list[str]] = [["team_slug", "team_name", "code", "valid_roles", "valid_statuses"]]
    for idx, team in enumerate(SERVICE_TEAMS):
        role_val = VALID_ROLES[idx] if idx < len(VALID_ROLES) else ""
        status_val = VALID_USER_STATUSES[idx] if idx < len(VALID_USER_STATUSES) else ""
        ref_rows.append([team["slug"], team["name"], team["code"], role_val, status_val])

    return build_xlsx_bytes([("AuthorizedUsers", rows), ("Reference", ref_rows)])


def sync_managed_workbook(db: sqlite3.Connection, workbook_path: str | Path) -> None:
    """Persist the administrator-managed Excel workbook to disk."""
    target = Path(workbook_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(export_users_workbook_bytes(db, include_hashes=True))


def build_blank_template_bytes() -> bytes:
    """Return a clean Excel import template with fictional sample row and reference sheet."""
    sample_rows = [
        list(EXCEL_REQUIRED_COLUMNS),
        [
            "j.doe",
            "j.doe@example.com",
            "Jane Doe",
            "operator",
            "windows,linux",
            "active",
            "",
        ],
    ]
    ref_rows = [["team_slug", "team_name", "valid_roles", "valid_statuses", "notes"]]
    notes = [
        "Never place plaintext passwords in password_hash.",
        "Generate Argon2id hashes via: python app.py --hash-password",
        "Leave password_hash blank to preserve an existing user's hash or for SSO-only accounts.",
    ]
    for idx, team in enumerate(SERVICE_TEAMS):
        ref_rows.append(
            [
                team["slug"],
                team["name"],
                VALID_ROLES[idx] if idx < len(VALID_ROLES) else "",
                VALID_USER_STATUSES[idx] if idx < len(VALID_USER_STATUSES) else "",
                notes[idx] if idx < len(notes) else "",
            ]
        )
    return build_xlsx_bytes([("AuthorizedUsers", sample_rows), ("Reference", ref_rows)])


def save_pending_import(instance_dir: Path, admin_user_id: int, preview: dict[str, Any]) -> str:
    """Persist validated import preview server-side for two-step admin confirmation."""
    pending_dir = instance_dir / "pending_imports"
    pending_dir.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(24)
    payload = {
        "admin_user_id": admin_user_id,
        "created_at": utc_now_iso(),
        "preview": preview,
    }
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    (pending_dir / f"{digest}.json").write_text(json.dumps(payload), encoding="utf-8")
    return token


def pop_pending_import(instance_dir: Path, admin_user_id: int, token: str) -> dict[str, Any] | None:
    """Retrieve and delete a pending import preview if bound to the confirming admin."""
    if not token:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    path = instance_dir / "pending_imports" / f"{digest}.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    finally:
        path.unlink(missing_ok=True)
    if data.get("admin_user_id") != admin_user_id:
        return None
    return data.get("preview")


# =============================================================================
# 8. ROUTING & INTEGRATION SETTINGS SERVICE
# =============================================================================

def list_routing_rules(active_only: bool = False) -> list[dict]:
    db = get_db()
    sql = "SELECT * FROM routing_rules"
    if active_only:
        sql += " WHERE is_active = 1"
    sql += " ORDER BY priority_order ASC, id ASC"
    return [dict(r) for r in db.execute(sql).fetchall()]


def get_integration_settings() -> dict[str, str]:
    db = get_db()
    rows = db.execute("SELECT key, value FROM integration_settings").fetchall()
    return {row["key"]: row["value"] for row in rows}


def update_integration_settings(updates: dict[str, str], actor_username: str) -> None:
    db = get_db()
    now = utc_now_iso()
    for key, value in updates.items():
        db.execute(
            """
            INSERT INTO integration_settings (key, value, updated_by, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value,
                updated_by = excluded.updated_by, updated_at = excluded.updated_at
            """,
            (key, value, actor_username, now),
        )
    record_audit_event(
        event_type="integration_setting_updated",
        actor_username=actor_username,
        target_type="integration_settings",
        target_id=",".join(sorted(updates.keys())),
        outcome="success",
        details=f"Updated non-secret integration settings: {updates}",
        db=db,
        commit=False,
    )
    db.commit()


def _rule_matches(rule: dict, event: dict[str, str]) -> bool:
    source_filter = (rule.get("source_filter") or "ALL").strip()
    event_source = (event.get("source") or "").strip()
    if source_filter.upper() != "ALL" and source_filter.lower() != event_source.lower():
        return False

    field_name = rule["match_field"]
    field_val = str(event.get(field_name) or "")
    pattern = rule["match_pattern"]
    op = rule["match_operator"]

    if op == "contains":
        return pattern.lower() in field_val.lower()
    if op == "equals":
        return field_val.strip().lower() == pattern.strip().lower()
    if op == "starts_with":
        return field_val.lower().startswith(pattern.lower())
    if op == "regex":
        try:
            return re.search(pattern, field_val, re.IGNORECASE) is not None
        except re.error:
            return False
    return False


def route_event(event: dict[str, str]) -> dict[str, str]:
    """Match an inbound event against active routing rules, falling back to default team."""
    rules = list_routing_rules(active_only=True)
    for rule in rules:
        if _rule_matches(rule, event):
            team_slug = rule["target_team_slug"]
            if team_slug not in TEAM_BY_SLUG:
                continue
            priority = rule.get("override_priority") or event.get("priority") or "Medium"
            if priority not in VALID_TICKET_PRIORITIES:
                priority = "Medium"
            return {
                "team_slug": team_slug,
                "priority": priority,
                "matched_rule_id": str(rule["id"]),
                "matched_rule_name": rule["name"],
            }

    settings = get_integration_settings()
    fallback_team = settings.get("default_fallback_team", "noc")
    if fallback_team not in TEAM_BY_SLUG:
        fallback_team = "noc"
    priority = event.get("priority") or "Medium"
    if priority not in VALID_TICKET_PRIORITIES:
        priority = "Medium"
    return {
        "team_slug": fallback_team,
        "priority": priority,
        "matched_rule_id": "",
        "matched_rule_name": f"Default fallback ({TEAM_BY_SLUG[fallback_team]['name']})",
    }


def create_routing_rule(
    name: str,
    source_filter: str,
    match_field: str,
    match_operator: str,
    match_pattern: str,
    target_team_slug: str,
    override_priority: str,
    priority_order: int,
    actor_username: str,
) -> tuple[bool, str]:
    """Validate and insert a new routing rule."""
    cleaned_name = (name or "").strip()
    cleaned_pattern = (match_pattern or "").strip()
    if not cleaned_name or len(cleaned_name) > 100:
        return False, "Rule name is required (max 100 chars)."
    if source_filter not in ("ALL", "xMatters", "Zoom"):
        return False, "Invalid source filter."
    if match_field not in ROUTING_FIELDS:
        return False, "Invalid match field."
    if match_operator not in ROUTING_OPERATORS:
        return False, "Invalid match operator."
    if not cleaned_pattern or len(cleaned_pattern) > 200:
        return False, "Match pattern is required (max 200 chars)."
    if match_operator == "regex":
        try:
            re.compile(cleaned_pattern)
        except re.error as exc:
            return False, f"Invalid regular expression: {exc}"
    if target_team_slug not in TEAM_BY_SLUG:
        return False, "Invalid target team."
    override_val = override_priority.strip() if override_priority else ""
    if override_val and override_val not in VALID_TICKET_PRIORITIES:
        return False, "Invalid override priority."

    now = utc_now_iso()
    db = get_db()
    cur = db.execute(
        """
        INSERT INTO routing_rules (
            name, source_filter, match_field, match_operator, match_pattern,
            target_team_slug, override_priority, priority_order, is_active, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
        """,
        (
            cleaned_name,
            source_filter,
            match_field,
            match_operator,
            cleaned_pattern,
            target_team_slug,
            override_val or None,
            max(1, min(9999, int(priority_order))),
            now,
            now,
        ),
    )
    record_audit_event(
        event_type="routing_rule_created",
        actor_username=actor_username,
        target_type="routing_rule",
        target_id=str(cur.lastrowid),
        outcome="success",
        details=f"Created routing rule '{cleaned_name}' ({match_field} {match_operator} '{cleaned_pattern}' -> {target_team_slug}).",
        db=db,
        commit=False,
    )
    db.commit()
    return True, "Routing rule created."


def toggle_routing_rule(rule_id: int, actor_username: str) -> tuple[bool, str]:
    db = get_db()
    row = db.execute("SELECT id, name, is_active FROM routing_rules WHERE id = ?", (rule_id,)).fetchone()
    if not row:
        return False, "Routing rule not found."
    new_state = 0 if row["is_active"] else 1
    db.execute(
        "UPDATE routing_rules SET is_active = ?, updated_at = ? WHERE id = ?",
        (new_state, utc_now_iso(), rule_id),
    )
    record_audit_event(
        event_type="routing_rule_updated",
        actor_username=actor_username,
        target_type="routing_rule",
        target_id=str(rule_id),
        outcome="success",
        details=f"Set routing rule '{row['name']}' active={bool(new_state)}.",
        db=db,
        commit=False,
    )
    db.commit()
    return True, f"Routing rule {'enabled' if new_state else 'disabled'}."


def delete_routing_rule(rule_id: int, actor_username: str) -> tuple[bool, str]:
    db = get_db()
    row = db.execute("SELECT id, name FROM routing_rules WHERE id = ?", (rule_id,)).fetchone()
    if not row:
        return False, "Routing rule not found."
    db.execute("DELETE FROM routing_rules WHERE id = ?", (rule_id,))
    record_audit_event(
        event_type="routing_rule_deleted",
        actor_username=actor_username,
        target_type="routing_rule",
        target_id=str(rule_id),
        outcome="success",
        details=f"Deleted routing rule '{row['name']}'.",
        db=db,
        commit=False,
    )
    db.commit()
    return True, "Routing rule deleted."


# =============================================================================
# 9. TICKET MANAGEMENT SERVICE
# =============================================================================

def _next_ticket_key(db: sqlite3.Connection) -> str:
    row = db.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM tickets").fetchone()
    return f"TKT-{1001 + int(row['max_id'])}"


def get_authorized_team_counts(authorized_slugs: list[str]) -> dict[str, int]:
    """Return open ticket counts keyed by team_slug, scoped strictly to authorized teams."""
    if not authorized_slugs:
        return {}
    db = get_db()
    placeholders = ",".join("?" for _ in authorized_slugs)
    rows = db.execute(
        f"""
        SELECT team_slug, COUNT(*) AS cnt
        FROM tickets
        WHERE team_slug IN ({placeholders})
          AND status NOT IN ('Resolved', 'Closed')
        GROUP BY team_slug
        """,
        authorized_slugs,
    ).fetchall()
    counts = {slug: 0 for slug in authorized_slugs}
    for row in rows:
        counts[row["team_slug"]] = int(row["cnt"])
    return counts


def list_team_tickets(
    team_slug: str,
    search: str = "",
    status_filter: str = "",
    priority_filter: str = "",
    source_filter: str = "",
    assignee_filter: str = "",
    current_user_id: int | None = None,
) -> list[dict]:
    """Search and filter tickets belonging to a specific service team."""
    db = get_db()
    clauses = ["t.team_slug = ?"]
    params: list = [team_slug]

    if search:
        term = f"%{search.strip().lower()}%"
        clauses.append(
            "("
            "LOWER(t.ticket_key) LIKE ? OR "
            "LOWER(COALESCE(t.external_event_id, '')) LIKE ? OR "
            "LOWER(t.title) LIKE ? OR "
            "LOWER(t.description) LIKE ? OR "
            "LOWER(COALESCE(u.full_name, '')) LIKE ? OR "
            "LOWER(COALESCE(u.username, '')) LIKE ?"
            ")"
        )
        params.extend([term, term, term, term, term, term])

    if status_filter and status_filter in VALID_TICKET_STATUSES:
        clauses.append("t.status = ?")
        params.append(status_filter)

    if priority_filter and priority_filter in VALID_TICKET_PRIORITIES:
        clauses.append("t.priority = ?")
        params.append(priority_filter)

    if source_filter and source_filter in VALID_SOURCE_SYSTEMS:
        clauses.append("t.source_system = ?")
        params.append(source_filter)

    if assignee_filter == "unassigned":
        clauses.append("t.assigned_to_user_id IS NULL")
    elif assignee_filter == "me" and current_user_id is not None:
        clauses.append("t.assigned_to_user_id = ?")
        params.append(current_user_id)

    where_sql = " AND ".join(clauses)
    rows = db.execute(
        f"""
        SELECT t.*, u.username AS assignee_username, u.full_name AS assignee_name
        FROM tickets t
        LEFT JOIN users u ON u.id = t.assigned_to_user_id
        WHERE {where_sql}
        ORDER BY
            CASE t.priority
                WHEN 'Critical' THEN 1
                WHEN 'High' THEN 2
                WHEN 'Medium' THEN 3
                ELSE 4
            END ASC,
            t.updated_at DESC,
            t.id DESC
        """,
        params,
    ).fetchall()
    return [dict(r) for r in rows]


def get_ticket_detail(ticket_id: int) -> tuple[dict | None, list[dict]]:
    """Fetch a single ticket with assignee metadata and chronological history."""
    db = get_db()
    row = db.execute(
        """
        SELECT t.*, u.username AS assignee_username, u.full_name AS assignee_name
        FROM tickets t
        LEFT JOIN users u ON u.id = t.assigned_to_user_id
        WHERE t.id = ?
        """,
        (ticket_id,),
    ).fetchone()
    if row is None:
        return None, []
    history = db.execute(
        """
        SELECT id, actor_username, action, field_name, old_value, new_value, note, created_at
        FROM ticket_history
        WHERE ticket_id = ?
        ORDER BY id DESC
        """,
        (ticket_id,),
    ).fetchall()
    return dict(row), [dict(h) for h in history]


def create_ticket(
    title: str,
    description: str,
    source_system: str,
    priority: str,
    team_slug: str,
    actor_username: str,
    external_event_id: str | None = None,
    assigned_to_user_id: int | None = None,
    routing_note: str | None = None,
) -> tuple[dict | None, str | None, bool]:
    """Create a new ticket (idempotently by external_event_id) and record history + audit."""
    cleaned_title = (title or "").strip()
    cleaned_desc = (description or "").strip()
    if not cleaned_title or len(cleaned_title) > 200:
        return None, "Ticket title is required (max 200 characters).", False
    if not cleaned_desc or len(cleaned_desc) > 4000:
        return None, "Ticket description is required (max 4000 characters).", False
    if source_system not in VALID_SOURCE_SYSTEMS:
        return None, "Invalid source system.", False
    if priority not in VALID_TICKET_PRIORITIES:
        return None, "Invalid priority.", False
    if team_slug not in TEAM_BY_SLUG:
        return None, "Invalid service team.", False

    db = get_db()
    ext_id = (external_event_id or "").strip() or None
    if ext_id:
        existing = db.execute(
            "SELECT * FROM tickets WHERE external_event_id = ?", (ext_id,)
        ).fetchone()
        if existing:
            return dict(existing), None, False

    now = utc_now_iso()
    ticket_key = _next_ticket_key(db)
    cur = db.execute(
        """
        INSERT INTO tickets (
            ticket_key, external_event_id, title, description, source_system,
            priority, status, team_slug, assigned_to_user_id,
            created_by, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, 'New', ?, ?, ?, ?, ?)
        """,
        (
            ticket_key,
            ext_id,
            cleaned_title,
            cleaned_desc,
            source_system,
            priority,
            team_slug,
            assigned_to_user_id,
            actor_username,
            now,
            now,
        ),
    )
    ticket_id = cur.lastrowid

    note_text = routing_note or f"Ticket created in {TEAM_BY_SLUG[team_slug]['name']} from {source_system}."
    db.execute(
        """
        INSERT INTO ticket_history (
            ticket_id, actor_username, action, field_name, old_value, new_value, note, created_at
        )
        VALUES (?, ?, 'created', 'team_slug', NULL, ?, ?, ?)
        """,
        (ticket_id, actor_username, team_slug, note_text, now),
    )
    record_audit_event(
        event_type="ticket_created",
        actor_username=actor_username,
        target_type="ticket",
        target_id=ticket_key,
        outcome="success",
        details=f"Created {ticket_key} ({source_system}, {priority}) assigned to team '{team_slug}'.",
        db=db,
        commit=False,
    )
    db.commit()
    created, _ = get_ticket_detail(ticket_id)
    return created, None, True


def update_ticket(
    ticket_id: int,
    status: str,
    priority: str,
    assigned_to_raw: str,
    target_team_slug: str,
    work_note: str,
    actor_user: dict,
) -> tuple[bool, str]:
    """Validate and apply permitted updates to a ticket with full field-level audit trail."""
    db = get_db()
    ticket, _ = get_ticket_detail(ticket_id)
    if ticket is None:
        return False, "Ticket not found."

    if status not in VALID_TICKET_STATUSES:
        return False, "Invalid ticket status selected."
    if priority not in VALID_TICKET_PRIORITIES:
        return False, "Invalid ticket priority selected."
    if target_team_slug not in TEAM_BY_SLUG:
        return False, "Invalid target service team."

    if target_team_slug != ticket["team_slug"] and actor_user["role"] not in ("team_lead", "admin"):
        return False, "Only a Team Lead or Administrator can transfer a ticket to another team."

    new_assignee_id: int | None = None
    new_assignee_label = "Unassigned"
    cleaned_assignee = (assigned_to_raw or "").strip()
    if cleaned_assignee:
        try:
            candidate_id = int(cleaned_assignee)
        except ValueError:
            return False, "Invalid assignee identifier."
        assignee_row = db.execute(
            """
            SELECT DISTINCT u.id, u.username, u.full_name
            FROM users u
            LEFT JOIN user_teams ut ON ut.user_id = u.id
            WHERE u.id = ? AND u.status = 'active'
              AND (ut.team_slug = ? OR u.role = 'admin')
            """,
            (candidate_id, target_team_slug),
        ).fetchone()
        if assignee_row is None:
            return False, "Selected assignee is not an active member of the target team."
        new_assignee_id = int(assignee_row["id"])
        new_assignee_label = f"{assignee_row['full_name']} ({assignee_row['username']})"

    cleaned_note = (work_note or "").strip()
    if len(cleaned_note) > 2000:
        return False, "Work note must be 2000 characters or fewer."

    now = utc_now_iso()
    actor_name = actor_user["username"]
    changes: list[tuple[str, str, str | None, str | None]] = []

    if ticket["status"] != status:
        changes.append(("status_changed", "status", ticket["status"], status))
    if ticket["priority"] != priority:
        changes.append(("priority_changed", "priority", ticket["priority"], priority))
    if ticket["team_slug"] != target_team_slug:
        changes.append(("transferred", "team_slug", ticket["team_slug"], target_team_slug))
    if ticket["assigned_to_user_id"] != new_assignee_id:
        old_label = (
            f"{ticket['assignee_name']} ({ticket['assignee_username']})"
            if ticket.get("assigned_to_user_id")
            else "Unassigned"
        )
        changes.append(("assigned", "assigned_to", old_label, new_assignee_label))

    if not changes and not cleaned_note:
        return False, "No changes or work note were submitted."

    db.execute(
        """
        UPDATE tickets
        SET status = ?, priority = ?, team_slug = ?, assigned_to_user_id = ?, updated_at = ?
        WHERE id = ?
        """,
        (status, priority, target_team_slug, new_assignee_id, now, ticket_id),
    )

    for idx, (action, field_name, old_val, new_val) in enumerate(changes):
        note_for_row = cleaned_note if idx == 0 and cleaned_note else None
        db.execute(
            """
            INSERT INTO ticket_history (
                ticket_id, actor_username, action, field_name, old_value, new_value, note, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ticket_id, actor_name, action, field_name, old_val, new_val, note_for_row, now),
        )

    if not changes and cleaned_note:
        db.execute(
            """
            INSERT INTO ticket_history (
                ticket_id, actor_username, action, field_name, old_value, new_value, note, created_at
            )
            VALUES (?, ?, 'note_added', 'work_note', NULL, NULL, ?, ?)
            """,
            (ticket_id, actor_name, cleaned_note, now),
        )

    summary_parts = [f"{f}: {o} -> {n}" for _, f, o, n in changes]
    if cleaned_note:
        summary_parts.append("work note added")

    event_type = "ticket_assigned" if len(changes) == 1 and changes[0][0] == "assigned" else "ticket_updated"
    record_audit_event(
        event_type=event_type,
        actor_username=actor_name,
        target_type="ticket",
        target_id=ticket["ticket_key"],
        outcome="success",
        details=f"Updated {ticket['ticket_key']}: {'; '.join(summary_parts)}.",
        db=db,
        commit=False,
    )
    db.commit()
    return True, f"Ticket {ticket['ticket_key']} updated."


# =============================================================================
# 10. XMATTERS & ZOOM INTEGRATIONS
# =============================================================================

_PRIORITY_MAP = {
    "critical": "Critical",
    "p1": "Critical",
    "high": "High",
    "p2": "High",
    "medium": "Medium",
    "normal": "Medium",
    "p3": "Medium",
    "low": "Low",
    "p4": "Low",
}
_ZOOM_TOKEN_CACHE: dict[str, Any] = {"access_token": None, "expires_at": 0.0}


def reset_zoom_token_cache() -> None:
    """Clear in-memory OAuth token cache."""
    _ZOOM_TOKEN_CACHE["access_token"] = None
    _ZOOM_TOKEN_CACHE["expires_at"] = 0.0


def _is_configured_val(val: str) -> bool:
    return bool(val and not val.startswith("replace-with-"))


def normalize_priority(raw_priority: str | None) -> str:
    if not raw_priority:
        return "Medium"
    cleaned = raw_priority.strip()
    if cleaned in VALID_TICKET_PRIORITIES:
        return cleaned
    return _PRIORITY_MAP.get(cleaned.lower(), "Medium")


def get_xmatters_status() -> dict[str, Any]:
    cfg = current_app.config
    base_url = cfg.get("XMATTERS_BASE_URL", "")
    base_ok = _is_configured_val(base_url) and base_url != "https://example.xmatters.com"
    auth_ok = _is_configured_val(cfg.get("XMATTERS_API_KEY", "")) or (
        _is_configured_val(cfg.get("XMATTERS_USERNAME", ""))
        and _is_configured_val(cfg.get("XMATTERS_PASSWORD", ""))
    )
    webhook_ok = _is_configured_val(cfg.get("XMATTERS_WEBHOOK_SECRET", ""))
    return {
        "base_url_configured": base_ok,
        "base_url_display": base_url if base_ok else "Not configured",
        "outbound_auth_configured": auth_ok,
        "webhook_secret_configured": webhook_ok,
    }


def verify_xmatters_signature(raw_body: bytes, signature_header: str | None) -> bool:
    """Verify HMAC-SHA256 webhook signature from xMatters (fail-closed)."""
    secret = current_app.config.get("XMATTERS_WEBHOOK_SECRET", "")
    if not _is_configured_val(secret) or not signature_header:
        return False

    submitted = signature_header.strip()
    if submitted.lower().startswith("sha256="):
        submitted = submitted.split("=", 1)[1].strip()

    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.lower(), submitted.lower())


def process_xmatters_webhook(payload: dict[str, Any]) -> tuple[dict | None, str | None, bool]:
    """Parse an inbound xMatters event, evaluate routing rules, and create/return ticket."""
    settings = get_integration_settings()
    if settings.get("xmatters_inbound_enabled", "true").lower() != "true":
        return None, "xMatters inbound event ingestion is currently disabled by administrator.", False

    if not isinstance(payload, dict):
        return None, "Invalid JSON payload object.", False

    event_id = str(payload.get("eventId") or payload.get("id") or "").strip()
    title = str(payload.get("title") or payload.get("summary") or "").strip()
    description = str(
        payload.get("description") or payload.get("body") or payload.get("message") or title
    ).strip()
    service = str(payload.get("service") or payload.get("ci") or payload.get("recipient") or "").strip()
    category = str(payload.get("category") or "").strip()
    priority = normalize_priority(str(payload.get("priority") or "Medium"))

    if not title:
        return None, "xMatters payload must include 'title' or 'summary'.", False

    external_id = f"XM-{event_id}" if event_id and not event_id.startswith("XM-") else (event_id or None)
    routing = route_event(
        {
            "source": "xMatters",
            "service": service,
            "title": title,
            "description": description,
            "category": category,
            "priority": priority,
        }
    )

    ticket, err, created = create_ticket(
        title=title,
        description=description,
        source_system="xMatters",
        priority=routing["priority"],
        team_slug=routing["team_slug"],
        actor_username="xmatters_webhook",
        external_event_id=external_id,
        routing_note=(
            f"Inbound xMatters event routed to {routing['team_slug']} "
            f"via rule '{routing['matched_rule_name']}'."
        ),
    )
    if err:
        return None, err, False

    record_audit_event(
        event_type="xmatters_webhook_received",
        actor_username="xmatters_webhook",
        target_type="ticket",
        target_id=ticket["ticket_key"],
        outcome="success",
        details=(
            f"xMatters event '{external_id or 'no-id'}' routed to '{routing['team_slug']}' "
            f"(rule='{routing['matched_rule_name']}', created={created})."
        ),
    )
    return ticket, None, created


def send_xmatters_event(
    title: str,
    description: str,
    priority: str,
    target_group: str,
    actor_username: str,
) -> tuple[bool, str]:
    """Send an outbound notification event to the configured xMatters REST API."""
    cfg = current_app.config
    base_url = cfg.get("XMATTERS_BASE_URL", "")
    api_key = cfg.get("XMATTERS_API_KEY", "")
    username = cfg.get("XMATTERS_USERNAME", "")
    password = cfg.get("XMATTERS_PASSWORD", "")

    if not _is_configured_val(base_url) or base_url == "https://example.xmatters.com":
        return False, "xMatters base URL is not configured."

    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    auth = None
    if _is_configured_val(api_key):
        headers["Authorization"] = f"Bearer {api_key}"
    elif _is_configured_val(username) and _is_configured_val(password):
        auth = (username, password)
    else:
        return False, "xMatters API credentials are not configured."

    endpoint = f"{base_url}/api/xm/1/events"
    body = {
        "properties": {"title": title, "description": description, "priority": priority},
        "recipients": [{"targetName": target_group}],
    }

    try:
        resp = requests.post(
            endpoint,
            json=body,
            headers=headers,
            auth=auth,
            timeout=cfg.get("XMATTERS_TIMEOUT_SECONDS", 10),
        )
        if resp.status_code >= 400:
            record_audit_event(
                event_type="integration_error",
                actor_username=actor_username,
                target_type="xmatters",
                target_id=target_group,
                outcome="failure",
                details=f"xMatters API returned HTTP {resp.status_code}.",
            )
            return False, f"xMatters API rejected the request (HTTP {resp.status_code})."
    except requests.RequestException:
        record_audit_event(
            event_type="integration_error",
            actor_username=actor_username,
            target_type="xmatters",
            target_id=target_group,
            outcome="failure",
            details="xMatters API request failed due to network or timeout error.",
        )
        return False, "Unable to reach xMatters API. Please check connectivity and configuration."

    return True, "xMatters notification dispatched."


def get_zoom_status() -> dict[str, Any]:
    cfg = current_app.config
    oauth_ok = (
        _is_configured_val(cfg.get("ZOOM_ACCOUNT_ID", ""))
        and _is_configured_val(cfg.get("ZOOM_CLIENT_ID", ""))
        and _is_configured_val(cfg.get("ZOOM_CLIENT_SECRET", ""))
    )
    return {
        "oauth_configured": oauth_ok,
        "host_configured": _is_configured_val(cfg.get("ZOOM_DEFAULT_HOST_USER", "")),
        "channel_configured": _is_configured_val(cfg.get("ZOOM_DEFAULT_CHANNEL_ID", "")),
        "webhook_secret_configured": _is_configured_val(cfg.get("ZOOM_WEBHOOK_SECRET_TOKEN", "")),
    }


def verify_zoom_webhook_signature(
    raw_body: bytes,
    signature_header: str | None,
    timestamp_header: str | None,
    max_skew_seconds: int = 300,
) -> bool:
    """Verify Zoom's v0 HMAC-SHA256 webhook signature and timestamp freshness."""
    secret = current_app.config.get("ZOOM_WEBHOOK_SECRET_TOKEN", "")
    if not _is_configured_val(secret) or not signature_header or not timestamp_header:
        return False
    try:
        req_ts = int(timestamp_header.strip())
    except ValueError:
        return False
    if abs(int(time.time()) - req_ts) > max_skew_seconds:
        return False
    try:
        body_text = raw_body.decode("utf-8")
    except UnicodeDecodeError:
        return False

    message = f"v0:{req_ts}:{body_text}"
    digest = hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(f"v0={digest}", signature_header.strip())


def build_zoom_url_validation_response(plain_token: str) -> dict[str, str] | None:
    """Compute Zoom endpoint.url_validation HMAC response."""
    secret = current_app.config.get("ZOOM_WEBHOOK_SECRET_TOKEN", "")
    if not _is_configured_val(secret) or not plain_token:
        return None
    encrypted = hmac.new(
        secret.encode("utf-8"),
        plain_token.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {"plainToken": plain_token, "encryptedToken": encrypted}


def process_zoom_webhook(payload: dict[str, Any]) -> tuple[dict | None, str | None, bool]:
    """Parse a verified Zoom event payload and route it into the matching team queue."""
    settings = get_integration_settings()
    if settings.get("zoom_inbound_enabled", "true").lower() != "true":
        return None, "Zoom inbound event ingestion is currently disabled by administrator.", False

    if not isinstance(payload, dict):
        return None, "Invalid JSON payload object.", False

    event_name = str(payload.get("event") or "").strip()
    obj = payload.get("payload", {}).get("object", {}) if isinstance(payload.get("payload"), dict) else {}

    title = str(
        payload.get("title")
        or obj.get("topic")
        or obj.get("issue_title")
        or (f"Zoom Event: {event_name}" if event_name else "")
    ).strip()
    if not title:
        return None, "Zoom event payload does not contain a ticket title or topic.", False

    description = str(
        payload.get("description")
        or obj.get("description")
        or f"Inbound Zoom webhook event '{event_name or 'support.alert'}' for topic '{title}'."
    ).strip()
    service = str(payload.get("service") or obj.get("service") or obj.get("category") or "").strip()
    priority = normalize_priority(str(payload.get("priority") or obj.get("priority") or "Medium"))
    raw_id = str(payload.get("eventId") or obj.get("uuid") or obj.get("id") or "").strip()
    ext_id = f"ZM-{raw_id}" if raw_id and not raw_id.startswith("ZM-") else (raw_id or None)

    routing = route_event(
        {
            "source": "Zoom",
            "service": service,
            "title": title,
            "description": description,
            "category": event_name,
            "priority": priority,
        }
    )

    ticket, err, created = create_ticket(
        title=title,
        description=description,
        source_system="Zoom",
        priority=routing["priority"],
        team_slug=routing["team_slug"],
        actor_username="zoom_webhook",
        external_event_id=ext_id,
        routing_note=(
            f"Inbound Zoom webhook '{event_name or 'event'}' routed to {routing['team_slug']} "
            f"via rule '{routing['matched_rule_name']}'."
        ),
    )
    if err:
        return None, err, False

    record_audit_event(
        event_type="zoom_webhook_received",
        actor_username="zoom_webhook",
        target_type="ticket",
        target_id=ticket["ticket_key"],
        outcome="success",
        details=f"Zoom event '{ext_id or 'no-id'}' routed to '{routing['team_slug']}' (created={created}).",
    )
    return ticket, None, created


def _get_zoom_access_token(actor_username: str) -> tuple[str | None, str | None]:
    """Obtain a Server-to-Server OAuth access token from Zoom."""
    cfg = current_app.config
    account_id = cfg.get("ZOOM_ACCOUNT_ID", "")
    client_id = cfg.get("ZOOM_CLIENT_ID", "")
    client_secret = cfg.get("ZOOM_CLIENT_SECRET", "")

    if not (_is_configured_val(account_id) and _is_configured_val(client_id) and _is_configured_val(client_secret)):
        return None, "Zoom OAuth credentials are not configured. Contact an administrator."

    now = time.time()
    if _ZOOM_TOKEN_CACHE["access_token"] and now < float(_ZOOM_TOKEN_CACHE["expires_at"]) - 30:
        return _ZOOM_TOKEN_CACHE["access_token"], None

    try:
        resp = requests.post(
            "https://zoom.us/oauth/token",
            params={"grant_type": "account_credentials", "account_id": account_id},
            auth=(client_id, client_secret),
            timeout=cfg.get("ZOOM_TIMEOUT_SECONDS", 10),
        )
        if resp.status_code >= 400:
            record_audit_event(
                event_type="integration_error",
                actor_username=actor_username,
                target_type="zoom_oauth",
                target_id="token",
                outcome="failure",
                details=f"Zoom OAuth token endpoint returned HTTP {resp.status_code}.",
            )
            return None, f"Zoom authentication failed (HTTP {resp.status_code})."

        data = resp.json()
        token = data.get("access_token")
        expires_in = int(data.get("expires_in", 3600))
        if not token:
            return None, "Zoom OAuth response did not include an access token."

        _ZOOM_TOKEN_CACHE["access_token"] = token
        _ZOOM_TOKEN_CACHE["expires_at"] = now + expires_in
        return token, None
    except (requests.RequestException, ValueError):
        record_audit_event(
            event_type="integration_error",
            actor_username=actor_username,
            target_type="zoom_oauth",
            target_id="token",
            outcome="failure",
            details="Zoom OAuth token request failed due to network or invalid response.",
        )
        return None, "Unable to reach Zoom OAuth service."


def create_zoom_meeting_for_ticket(ticket: dict, actor_user: dict) -> tuple[bool, str]:
    """Create a Zoom incident bridge meeting via documented Zoom REST API and attach to ticket."""
    cfg = current_app.config
    host_user = cfg.get("ZOOM_DEFAULT_HOST_USER", "")
    if not _is_configured_val(host_user):
        return False, "Zoom default host user (ZOOM_DEFAULT_HOST_USER) is not configured."

    token, err = _get_zoom_access_token(actor_user["username"])
    if err:
        return False, err

    topic = f"[{ticket['ticket_key']}] {ticket['title']}"[:200]
    try:
        resp = requests.post(
            f"https://api.zoom.us/v2/users/{host_user}/meetings",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json={
                "topic": topic,
                "type": 1,
                "settings": {"waiting_room": True, "join_before_host": False, "mute_upon_entry": True},
            },
            timeout=cfg.get("ZOOM_TIMEOUT_SECONDS", 10),
        )
        if resp.status_code >= 400:
            record_audit_event(
                event_type="integration_error",
                actor_username=actor_user["username"],
                target_type="zoom_meeting",
                target_id=ticket["ticket_key"],
                outcome="failure",
                details=f"Zoom Create Meeting API returned HTTP {resp.status_code}.",
            )
            return False, f"Zoom could not create meeting (HTTP {resp.status_code})."

        data = resp.json()
        meeting_id = str(data.get("id") or "")
        join_url = str(data.get("join_url") or "")
        if not meeting_id or not join_url:
            return False, "Zoom returned an incomplete meeting response."
    except (requests.RequestException, ValueError):
        record_audit_event(
            event_type="integration_error",
            actor_username=actor_user["username"],
            target_type="zoom_meeting",
            target_id=ticket["ticket_key"],
            outcome="failure",
            details="Zoom Create Meeting API request failed due to network or parse error.",
        )
        return False, "Unable to reach Zoom Meetings API."

    now = utc_now_iso()
    db = get_db()
    db.execute(
        """
        UPDATE tickets
        SET zoom_meeting_id = ?, zoom_join_url = ?, updated_at = ?
        WHERE id = ?
        """,
        (meeting_id, join_url, now, ticket["id"]),
    )
    db.execute(
        """
        INSERT INTO ticket_history (
            ticket_id, actor_username, action, field_name, old_value, new_value, note, created_at
        )
        VALUES (?, ?, 'zoom_meeting_created', 'zoom_meeting_id', ?, ?, ?, ?)
        """,
        (
            ticket["id"],
            actor_user["username"],
            ticket.get("zoom_meeting_id"),
            meeting_id,
            f"Zoom incident bridge created (Meeting ID: {meeting_id}).",
            now,
        ),
    )
    record_audit_event(
        event_type="zoom_meeting_created",
        actor_username=actor_user["username"],
        target_type="ticket",
        target_id=ticket["ticket_key"],
        outcome="success",
        details=f"Created Zoom bridge {meeting_id} for {ticket['ticket_key']}.",
        db=db,
        commit=False,
    )
    db.commit()
    return True, f"Zoom incident bridge created (Meeting ID: {meeting_id})."


def send_zoom_chat_notification(ticket: dict, custom_message: str, actor_user: dict) -> tuple[bool, str]:
    """Post an incident update to the configured Zoom Team Chat channel."""
    cfg = current_app.config
    channel_id = cfg.get("ZOOM_DEFAULT_CHANNEL_ID", "")
    if not _is_configured_val(channel_id):
        return False, "Zoom Team Chat channel (ZOOM_DEFAULT_CHANNEL_ID) is not configured."

    token, err = _get_zoom_access_token(actor_user["username"])
    if err:
        return False, err

    summary_note = (custom_message or "").strip()
    message_text = f"[{ticket['ticket_key']}] ({ticket['priority']} / {ticket['status']}) {ticket['title']}"
    if summary_note:
        message_text += f" — {summary_note}"

    try:
        resp = requests.post(
            "https://api.zoom.us/v2/chat/users/me/messages",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json={"message": message_text[:1000], "to_channel": channel_id},
            timeout=cfg.get("ZOOM_TIMEOUT_SECONDS", 10),
        )
        if resp.status_code >= 400:
            record_audit_event(
                event_type="integration_error",
                actor_username=actor_user["username"],
                target_type="zoom_chat",
                target_id=ticket["ticket_key"],
                outcome="failure",
                details=f"Zoom Chat API returned HTTP {resp.status_code}.",
            )
            return False, f"Zoom Team Chat API returned HTTP {resp.status_code}."
    except requests.RequestException:
        record_audit_event(
            event_type="integration_error",
            actor_username=actor_user["username"],
            target_type="zoom_chat",
            target_id=ticket["ticket_key"],
            outcome="failure",
            details="Zoom Chat API request failed due to network error.",
        )
        return False, "Unable to reach Zoom Team Chat API."

    now = utc_now_iso()
    db = get_db()
    db.execute(
        """
        INSERT INTO ticket_history (
            ticket_id, actor_username, action, field_name, old_value, new_value, note, created_at
        )
        VALUES (?, ?, 'zoom_chat_sent', 'zoom_chat', NULL, ?, ?, ?)
        """,
        (ticket["id"], actor_user["username"], channel_id, message_text[:500], now),
    )
    record_audit_event(
        event_type="zoom_chat_sent",
        actor_username=actor_user["username"],
        target_type="ticket",
        target_id=ticket["ticket_key"],
        outcome="success",
        details=f"Sent Zoom Team Chat update for {ticket['ticket_key']}.",
        db=db,
        commit=False,
    )
    db.commit()
    return True, "Zoom Team Chat notification sent."


# =============================================================================
# 11. DATABASE INITIALIZATION & SAMPLE SEEDING
# =============================================================================

def _bootstrap_users_from_workbook(app: Flask, db: sqlite3.Connection) -> None:
    user_count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if user_count > 0:
        return

    managed_path = Path(app.config["MANAGED_WORKBOOK_PATH"])
    initial_path = Path(app.config["INITIAL_WORKBOOK_PATH"])
    source_path = managed_path if managed_path.exists() else initial_path
    if not source_path.exists():
        return

    raw_bytes = source_path.read_bytes()
    preview = parse_and_validate_workbook(raw_bytes, db)
    if preview["valid_rows"]:
        apply_workbook_records(preview["valid_rows"], db, actor_username="system_bootstrap")
        managed_path.parent.mkdir(parents=True, exist_ok=True)
        if not managed_path.exists():
            managed_path.write_bytes(raw_bytes)


def _seed_sample_tickets(db: sqlite3.Connection) -> None:
    now = utc_now_iso()
    user_lookup = {
        row["username"]: row["id"]
        for row in db.execute("SELECT id, username FROM users").fetchall()
    }
    samples = [
        ("TKT-1001", "XM-90421", "Active Directory replication lag on DC-EAST-02",
         "xMatters alert detected >15 min SYSVOL/AD replication latency between DC-EAST-01 and DC-EAST-02.",
         "xMatters", "High", "Open", "windows", user_lookup.get("win.operator"), None, None),
        ("TKT-1002", "XM-90422", "EKS production node group scaling limit reached",
         "Cluster autoscaler reported max node count (24) in us-east-1 prod-eks-01 during peak traffic.",
         "xMatters", "Critical", "In Progress", "cloudops", user_lookup.get("cloud.lead"),
         "94820193842", "https://zoom.us/j/94820193842"),
        ("TKT-1003", "XM-90423", "BGP peer flap on core-rtr-01 ISP-B circuit",
         "Core router core-rtr-01 logged three BGP Hold Timer Expired events on GigabitEthernet0/0/2.",
         "xMatters", "Critical", "New", "network", None, None, None),
        ("TKT-1004", "ZM-31004", "SAN Volume Snapshot Replication Warning on NetApp-04",
         "Zoom alert forwarded from NOC bridge: SnapMirror lag exceeded 4 hours for volume vol_erp_prod.",
         "Zoom", "Medium", "Pending", "storage-backup", None, None, None),
        ("TKT-1005", "XM-90425", "RHEL 9 kernel security patch reboot verification",
         "Scheduled maintenance follow-up: confirm systemd services healthy on app-lnx-11 through app-lnx-14.",
         "Manual", "Low", "Resolved", "linux", None, None, None),
        ("TKT-1006", "XM-90426", "PostgreSQL primary connection pool saturation (pgbouncer)",
         "Active client connections reached 92% of max_client_conn on pg-orders-prod-01.",
         "xMatters", "High", "Open", "databases", None, None, None),
        ("TKT-1007", "XM-90427", "Kafka consumer lag spike on billing-events topic",
         "Consumer group billing-settlement-v2 lagging by 48,000 messages across partitions 0-7.",
         "xMatters", "High", "New", "middleware", None, None, None),
        ("TKT-1008", "XM-90428", "Control-M nightly ETL batch job EOD_LEDGER_01 delayed",
         "Predecessor file-watcher condition not met by 02:30 UTC SLA threshold.",
         "xMatters", "Medium", "In Progress", "control-m", None, None, None),
        ("TKT-1009", "XM-90429", "DB2 tablespace TS_CLAIMS_DATA 88% full on DB2PROD1",
         "Automated monitor triggered high watermark warning; auto-extend threshold check required.",
         "xMatters", "High", "New", "db2", None, None, None),
        ("TKT-1010", "ZM-31010", "NOC Major Incident Bridge - Multi-region synthetic latency",
         "Escalated from Zoom incident bridge after synthetic probes reported elevated RTT across US-East.",
         "Zoom", "Critical", "Open", "noc", user_lookup.get("noc.lead"),
         "91234567890", "https://zoom.us/j/91234567890"),
    ]
    for (ticket_key, ext_id, title, desc, source_sys, prio, status, team_slug, assigned_id, zm_id, zm_url) in samples:
        cur = db.execute(
            """
            INSERT INTO tickets (
                ticket_key, external_event_id, title, description, source_system,
                priority, status, team_slug, assigned_to_user_id,
                zoom_meeting_id, zoom_join_url, created_by, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'system_seed', ?, ?)
            """,
            (ticket_key, ext_id, title, desc, source_sys, prio, status, team_slug, assigned_id, zm_id, zm_url, now, now),
        )
        db.execute(
            """
            INSERT INTO ticket_history (ticket_id, actor_username, action, field_name, old_value, new_value, note, created_at)
            VALUES (?, 'system_seed', 'created', 'team_slug', NULL, ?, ?, ?)
            """,
            (cur.lastrowid, team_slug, f"Sample ticket seeded from {source_sys} for {team_slug}.", now),
        )


def init_db(app: Flask) -> None:
    """Initialize database schema, default settings, routing rules, workbook users, and sample tickets."""
    db_path = Path(app.config["DATABASE_PATH"])
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with app.app_context():
        db = get_db()
        db.executescript(SCHEMA_SQL)
        now = utc_now_iso()
        for key, value in DEFAULT_INTEGRATION_SETTINGS.items():
            db.execute(
                "INSERT OR IGNORE INTO integration_settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, ?)",
                (key, value, "system", now),
            )
        if db.execute("SELECT COUNT(*) FROM routing_rules").fetchone()[0] == 0:
            for name, src, field, op, pattern, team, override_prio, order in DEFAULT_ROUTING_RULES:
                db.execute(
                    """
                    INSERT INTO routing_rules (
                        name, source_filter, match_field, match_operator, match_pattern,
                        target_team_slug, override_priority, priority_order, is_active, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (name, src, field, op, pattern, team, override_prio, order, now, now),
                )
        db.commit()
        _bootstrap_users_from_workbook(app, db)
        if app.config.get("SEED_SAMPLE_DATA", True) and db.execute("SELECT COUNT(*) FROM tickets").fetchone()[0] == 0:
            _seed_sample_tickets(db)
        db.commit()


# =============================================================================
# 12. FLASK BLUEPRINTS & ROUTES (ALL RENDERED VIA SINGLE TEMPLATE: app.html)
# =============================================================================

main_bp = Blueprint("main", __name__)
auth_bp = Blueprint("auth", __name__)
tickets_bp = Blueprint("tickets", __name__)
admin_bp = Blueprint("admin", __name__, url_prefix="/admin")
webhooks_bp = Blueprint("webhooks", __name__, url_prefix="/webhooks")


@main_bp.get("/")
def dashboard():
    """Render the responsive 10-tile service dashboard (auto-logout when returning from a tile)."""
    if g.get("current_user") is not None and session.get("entered_team_tile"):
        clear_user_session(reason="auto_logout")
        flash("You have been automatically signed out upon leaving the team tile.", "info")

    user = g.get("current_user")
    authorized_slugs = [t["slug"] for t in SERVICE_TEAMS if can_access_team(user, t["slug"])]
    open_counts = get_authorized_team_counts(authorized_slugs) if user else {}
    tiles = [
        {
            **t,
            "is_authorized": t["slug"] in authorized_slugs,
            "open_count": open_counts.get(t["slug"]) if t["slug"] in authorized_slugs else None,
        }
        for t in SERVICE_TEAMS
    ]
    return render_template("app.html", page="dashboard", tiles=tiles)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Render sign-in page and verify credentials."""
    next_param = request.values.get("next", "")
    safe_next = next_param if is_safe_redirect_url(next_param) else ""

    if g.get("current_user") is not None:
        return redirect(get_safe_redirect_target(safe_next))
    if g.get("session_expired_notice"):
        flash("Your session expired due to inactivity. Please sign in again.", "warning")

    error_message = None
    entered_username = ""
    if request.method == "POST":
        entered_username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        user, error_message = authenticate_user(entered_username, password)
        if user is not None:
            establish_user_session(user)
            flash(f"Signed in as {user['full_name']}.", "success")
            return redirect(get_safe_redirect_target(safe_next))

    return render_template(
        "app.html",
        page="login",
        error_message=error_message,
        entered_username=entered_username,
        next_url=safe_next,
        sso_enabled=current_app.config.get("SSO_TRUSTED_HEADER_ENABLED", False),
    )


@auth_bp.post("/logout")
def logout():
    """Sign out the current user and clear session."""
    clear_user_session(reason="logout")
    flash("You have been signed out.", "info")
    return redirect(url_for("main.dashboard"))


@tickets_bp.get("/teams/<team_slug>")
@team_access_required
def team_queue(team_slug: str):
    """Display searchable, filterable tickets for an authorized service team."""
    session["entered_team_tile"] = True
    team = TEAM_BY_SLUG[team_slug]
    search = request.args.get("q", "").strip()
    status_filter = request.args.get("status", "").strip()
    priority_filter = request.args.get("priority", "").strip()
    source_filter = request.args.get("source", "").strip()
    assignee_filter = request.args.get("assignee", "").strip()

    tickets = list_team_tickets(
        team_slug=team_slug,
        search=search,
        status_filter=status_filter,
        priority_filter=priority_filter,
        source_filter=source_filter,
        assignee_filter=assignee_filter,
        current_user_id=g.current_user["id"],
    )
    has_active_filters = any([search, status_filter, priority_filter, source_filter, assignee_filter])

    return render_template(
        "app.html",
        page="team_tickets",
        team=team,
        tickets=tickets,
        can_edit=can_edit_tickets(g.current_user),
        statuses=TICKET_STATUSES,
        priorities=TICKET_PRIORITIES,
        sources=VALID_SOURCE_SYSTEMS,
        status_meta=STATUS_META,
        priority_meta=PRIORITY_META,
        filters={
            "q": search,
            "status": status_filter,
            "priority": priority_filter,
            "source": source_filter,
            "assignee": assignee_filter,
        },
        has_active_filters=has_active_filters,
    )


@tickets_bp.route("/teams/<team_slug>/tickets/new", methods=["GET", "POST"])
@team_access_required
@edit_permission_required
def new_ticket(team_slug: str):
    """Create a manual or sample ticket within an authorized team."""
    session["entered_team_tile"] = True
    team = TEAM_BY_SLUG[team_slug]
    members = list_active_team_members(team_slug)

    if request.method == "POST":
        if request.form.get("action") == "create_sample":
            title = f"[{team['name']}] Sample service health check event"
            description = (
                f"Sample diagnostic ticket created by {g.current_user['username']} "
                f"to verify {team['name']} queue routing, updates, and audit history."
            )
            priority = "Medium"
            source_system = "Manual"
            assignee_id = g.current_user["id"]
        else:
            title = request.form.get("title", "")
            description = request.form.get("description", "")
            priority = request.form.get("priority", "Medium")
            source_system = request.form.get("source_system", "Manual")
            raw_assignee = request.form.get("assigned_to", "").strip()
            assignee_id = int(raw_assignee) if raw_assignee.isdigit() else None
            if assignee_id is not None and not any(m["id"] == assignee_id for m in members):
                flash("Selected assignee is not an active member of this team.", "error")
                return render_template(
                    "app.html",
                    page="ticket_new",
                    team=team,
                    members=members,
                    priorities=TICKET_PRIORITIES,
                    sources=VALID_SOURCE_SYSTEMS,
                    form_data=request.form,
                ), 400

        ticket, err, _ = create_ticket(
            title=title,
            description=description,
            source_system=source_system,
            priority=priority,
            team_slug=team_slug,
            actor_username=g.current_user["username"],
            assigned_to_user_id=assignee_id,
        )
        if err:
            flash(err, "error")
            return render_template(
                "app.html",
                page="ticket_new",
                team=team,
                members=members,
                priorities=TICKET_PRIORITIES,
                sources=VALID_SOURCE_SYSTEMS,
                form_data=request.form,
            ), 400

        flash(f"Ticket {ticket['ticket_key']} created.", "success")
        return redirect(url_for("tickets.ticket_detail", ticket_id=ticket["id"]))

    return render_template(
        "app.html",
        page="ticket_new",
        team=team,
        members=members,
        priorities=TICKET_PRIORITIES,
        sources=VALID_SOURCE_SYSTEMS,
        form_data={},
    )


def _load_authorized_ticket(ticket_id: int) -> tuple[dict, list[dict]]:
    ticket, history = get_ticket_detail(ticket_id)
    if ticket is None:
        abort(404)
    if not can_access_team(g.current_user, ticket["team_slug"]):
        record_audit_event(
            event_type="access_denied",
            actor_username=g.current_user["username"],
            target_type="ticket",
            target_id=ticket["ticket_key"],
            outcome="denied",
            details=(
                f"Unauthorized attempt to access ticket '{ticket['ticket_key']}' "
                f"in team '{ticket['team_slug']}'."
            ),
        )
        abort(403)
    session["entered_team_tile"] = True
    return ticket, history


@tickets_bp.get("/tickets/<int:ticket_id>")
@login_required
def ticket_detail(ticket_id: int):
    """Display full ticket details, update form (if permitted), Zoom tools, and audit history."""
    ticket, history = _load_authorized_ticket(ticket_id)
    team = TEAM_BY_SLUG[ticket["team_slug"]]
    members = list_active_team_members(ticket["team_slug"])

    return render_template(
        "app.html",
        page="ticket_detail",
        ticket=ticket,
        history=history,
        team=team,
        members=members,
        all_teams=SERVICE_TEAMS,
        statuses=TICKET_STATUSES,
        priorities=TICKET_PRIORITIES,
        status_meta=STATUS_META,
        priority_meta=PRIORITY_META,
        can_edit=can_edit_tickets(g.current_user),
        can_transfer=g.current_user["role"] in ("team_lead", "admin"),
        zoom_status=get_zoom_status(),
    )


@tickets_bp.post("/tickets/<int:ticket_id>/update")
@login_required
@edit_permission_required
def ticket_update(ticket_id: int):
    """Validate and apply permitted ticket field updates."""
    ticket, _ = _load_authorized_ticket(ticket_id)
    new_status = request.form.get("status", ticket["status"]).strip()
    new_priority = request.form.get("priority", ticket["priority"]).strip()
    assigned_to_raw = request.form.get("assigned_to", "").strip()
    target_team_slug = request.form.get("team_slug", ticket["team_slug"]).strip()
    work_note = request.form.get("work_note", "")

    ok, msg = update_ticket(
        ticket_id=ticket_id,
        status=new_status,
        priority=new_priority,
        assigned_to_raw=assigned_to_raw,
        target_team_slug=target_team_slug,
        work_note=work_note,
        actor_user=g.current_user,
    )
    flash(msg, "success" if ok else "error")

    if ok and not can_access_team(g.current_user, target_team_slug):
        return redirect(url_for("main.dashboard"))
    return redirect(url_for("tickets.ticket_detail", ticket_id=ticket_id))


@tickets_bp.post("/tickets/<int:ticket_id>/zoom")
@login_required
@edit_permission_required
def ticket_zoom_action(ticket_id: int):
    """Trigger documented Zoom integration actions for an authorized ticket."""
    ticket, _ = _load_authorized_ticket(ticket_id)
    zoom_action = request.form.get("zoom_action", "").strip()

    if zoom_action == "create_meeting":
        ok, msg = create_zoom_meeting_for_ticket(ticket, g.current_user)
    elif zoom_action == "send_chat":
        ok, msg = send_zoom_chat_notification(ticket, request.form.get("chat_message", ""), g.current_user)
    else:
        ok, msg = False, "Unsupported Zoom action."

    flash(msg, "success" if ok else "error")
    return redirect(url_for("tickets.ticket_detail", ticket_id=ticket_id))


def _instance_dir() -> Path:
    return Path(current_app.config["DATABASE_PATH"]).parent


@admin_bp.get("")
@admin_bp.get("/")
@admin_required
def index():
    """Admin overview dashboard."""
    db = get_db()
    stats = {
        "users_total": db.execute("SELECT COUNT(*) FROM users").fetchone()[0],
        "users_active": db.execute("SELECT COUNT(*) FROM users WHERE status = 'active'").fetchone()[0],
        "tickets_open": db.execute(
            "SELECT COUNT(*) FROM tickets WHERE status NOT IN ('Resolved', 'Closed')"
        ).fetchone()[0],
        "routing_rules_active": db.execute(
            "SELECT COUNT(*) FROM routing_rules WHERE is_active = 1"
        ).fetchone()[0],
        "audit_events": db.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0],
    }
    return render_template(
        "app.html",
        page="admin_index",
        stats=stats,
        xmatters_status=get_xmatters_status(),
        zoom_status=get_zoom_status(),
    )


@admin_bp.get("/users")
@admin_required
def users_list():
    """List authorized users, roles, and team memberships."""
    return render_template(
        "app.html",
        page="admin_users",
        users=list_users_with_teams(),
        role_defs=ROLE_DEFINITIONS,
        managed_workbook_path=current_app.config["MANAGED_WORKBOOK_PATH"],
    )


@admin_bp.route("/users/<int:user_id>/edit", methods=["GET", "POST"])
@admin_required
def user_edit(user_id: int):
    """Edit a user's role, status, and team memberships and sync the managed workbook."""
    target_user = get_user_by_id(user_id)
    if target_user is None:
        abort(404)
    target_user.pop("password_hash", None)

    if request.method == "POST":
        full_name = request.form.get("full_name", "")
        email = request.form.get("email", "")
        role = request.form.get("role", "")
        status = request.form.get("status", "")
        selected_teams = request.form.getlist("teams")

        ok, msg = update_user_admin(
            user_id=user_id,
            full_name=full_name,
            email=email,
            role=role,
            status=status,
            teams=selected_teams,
            actor_username=g.current_user["username"],
        )
        if ok:
            sync_managed_workbook(get_db(), current_app.config["MANAGED_WORKBOOK_PATH"])
            flash(msg, "success")
            return redirect(url_for("admin.users_list"))

        flash(msg, "error")
        target_user["full_name"] = full_name
        target_user["email"] = email
        target_user["role"] = role
        target_user["status"] = status
        target_user["teams"] = selected_teams

    return render_template(
        "app.html",
        page="admin_user_edit",
        target_user=target_user,
        all_teams=SERVICE_TEAMS,
        roles=VALID_ROLES,
        role_defs=ROLE_DEFINITIONS,
        statuses=VALID_USER_STATUSES,
    )


@admin_bp.route("/import", methods=["GET", "POST"])
@admin_required
def import_excel():
    """Upload an Excel workbook, validate rows, and render a preview before applying."""
    preview = None
    confirm_token = ""

    if request.method == "POST":
        uploaded = request.files.get("workbook")
        if uploaded is None or not uploaded.filename:
            flash("Please choose an .xlsx Excel file to upload.", "error")
            return render_template("app.html", page="admin_import", preview=None, confirm_token=""), 400

        if not uploaded.filename.lower().endswith(".xlsx"):
            record_audit_event(
                event_type="excel_import_rejected",
                actor_username=g.current_user["username"],
                target_type="excel_workbook",
                target_id=uploaded.filename,
                outcome="failure",
                details="Rejected file upload because extension is not .xlsx.",
            )
            flash("Only .xlsx Excel workbooks are supported.", "error")
            return render_template("app.html", page="admin_import", preview=None, confirm_token=""), 400

        raw_bytes = uploaded.read()
        try:
            preview = parse_and_validate_workbook(raw_bytes, get_db())
        except ValueError as exc:
            record_audit_event(
                event_type="excel_import_rejected",
                actor_username=g.current_user["username"],
                target_type="excel_workbook",
                target_id=uploaded.filename,
                outcome="failure",
                details=f"Workbook parsing failed: {exc}",
            )
            flash(str(exc), "error")
            return render_template("app.html", page="admin_import", preview=None, confirm_token=""), 400

        if preview["header_errors"]:
            record_audit_event(
                event_type="excel_import_rejected",
                actor_username=g.current_user["username"],
                target_type="excel_workbook",
                target_id=uploaded.filename,
                outcome="failure",
                details="; ".join(preview["header_errors"]),
            )
            flash(preview["header_errors"][0], "error")
        else:
            record_audit_event(
                event_type="excel_import_preview",
                actor_username=g.current_user["username"],
                target_type="excel_workbook",
                target_id=uploaded.filename,
                outcome="success",
                details=(
                    f"Previewed Excel import '{uploaded.filename}': "
                    f"{preview['summary']['added']} add, {preview['summary']['updated']} update, "
                    f"{preview['summary']['unchanged']} unchanged, {preview['summary']['rejected']} rejected."
                ),
            )
            if preview["valid_rows"] and (preview["summary"]["added"] > 0 or preview["summary"]["updated"] > 0):
                confirm_token = save_pending_import(_instance_dir(), g.current_user["id"], preview)

    return render_template("app.html", page="admin_import", preview=preview, confirm_token=confirm_token)


@admin_bp.post("/import/confirm")
@admin_required
def import_excel_confirm():
    """Apply previously previewed and validated Excel workbook changes."""
    token = request.form.get("confirm_token", "").strip()
    preview = pop_pending_import(_instance_dir(), g.current_user["id"], token)
    if preview is None:
        flash("Import preview expired or is invalid. Please upload and preview the file again.", "error")
        return redirect(url_for("admin.import_excel"))

    valid_rows = preview.get("valid_rows", [])
    if not valid_rows:
        flash("No valid changes to apply.", "warning")
        return redirect(url_for("admin.import_excel"))

    counts = apply_workbook_records(valid_rows, get_db(), actor_username=g.current_user["username"])
    sync_managed_workbook(get_db(), current_app.config["MANAGED_WORKBOOK_PATH"])
    flash(
        f"Excel import applied: {counts['added']} added, {counts['updated']} updated, "
        f"{counts['unchanged']} unchanged.",
        "success",
    )
    return redirect(url_for("admin.users_list"))


@admin_bp.get("/download-workbook")
@admin_required
def download_workbook():
    """Download current authorized users workbook (password_hash blanked for safety)."""
    xlsx_bytes = export_users_workbook_bytes(get_db(), include_hashes=False)
    return Response(
        xlsx_bytes,
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="authorized_users_export.xlsx"'},
    )


@admin_bp.get("/download-template")
@admin_required
def download_template():
    """Download blank Excel import template with fictional sample row and reference sheet."""
    return Response(
        build_blank_template_bytes(),
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="authorized_users_template.xlsx"'},
    )


@admin_bp.route("/routing", methods=["GET", "POST"])
@admin_required
def routing_rules():
    """Manage xMatters/Zoom routing rules and test rule evaluation."""
    test_result = None
    test_input = {"source": "xMatters", "service": "", "title": "", "description": "", "priority": "Medium"}

    if request.method == "POST":
        action = request.form.get("action", "")
        if action == "create":
            ok, msg = create_routing_rule(
                name=request.form.get("name", ""),
                source_filter=request.form.get("source_filter", "ALL"),
                match_field=request.form.get("match_field", "service"),
                match_operator=request.form.get("match_operator", "contains"),
                match_pattern=request.form.get("match_pattern", ""),
                target_team_slug=request.form.get("target_team_slug", ""),
                override_priority=request.form.get("override_priority", ""),
                priority_order=int(request.form.get("priority_order") or 100),
                actor_username=g.current_user["username"],
            )
            flash(msg, "success" if ok else "error")
            return redirect(url_for("admin.routing_rules"))
        if action == "toggle":
            ok, msg = toggle_routing_rule(int(request.form.get("rule_id") or 0), g.current_user["username"])
            flash(msg, "success" if ok else "error")
            return redirect(url_for("admin.routing_rules"))
        if action == "delete":
            ok, msg = delete_routing_rule(int(request.form.get("rule_id") or 0), g.current_user["username"])
            flash(msg, "success" if ok else "error")
            return redirect(url_for("admin.routing_rules"))
        if action == "test_route":
            test_input = {
                "source": request.form.get("test_source", "xMatters"),
                "service": request.form.get("test_service", ""),
                "title": request.form.get("test_title", ""),
                "description": request.form.get("test_description", ""),
                "priority": request.form.get("test_priority", "Medium"),
            }
            test_result = route_event(test_input)

    return render_template(
        "app.html",
        page="admin_routing",
        rules=list_routing_rules(),
        all_teams=SERVICE_TEAMS,
        team_by_slug=TEAM_BY_SLUG,
        routing_fields=ROUTING_FIELDS,
        routing_operators=ROUTING_OPERATORS,
        priorities=VALID_TICKET_PRIORITIES,
        test_result=test_result,
        test_input=test_input,
    )


@admin_bp.route("/integrations", methods=["GET", "POST"])
@admin_required
def integrations():
    """Display non-secret integration configuration status and operational toggles."""
    if request.method == "POST":
        action = request.form.get("action", "save_settings")
        if action == "save_settings":
            fallback = request.form.get("default_fallback_team", "noc")
            if fallback not in TEAM_BY_SLUG:
                flash("Invalid fallback team selected.", "error")
            else:
                xm_enabled = "true" if request.form.get("xmatters_inbound_enabled") == "on" else "false"
                zm_enabled = "true" if request.form.get("zoom_inbound_enabled") == "on" else "false"
                update_integration_settings(
                    {
                        "default_fallback_team": fallback,
                        "xmatters_inbound_enabled": xm_enabled,
                        "zoom_inbound_enabled": zm_enabled,
                    },
                    actor_username=g.current_user["username"],
                )
                flash("Integration operational settings updated.", "success")
            return redirect(url_for("admin.integrations"))

        if action == "test_xmatters":
            target_group = request.form.get("test_target_group", "NOC").strip() or "NOC"
            ok, msg = send_xmatters_event(
                title="Service Desk Integration Health Check",
                description="Administrative connectivity test from Service Desk Ticket Router.",
                priority="Low",
                target_group=target_group,
                actor_username=g.current_user["username"],
            )
            flash(msg, "success" if ok else "error")
            return redirect(url_for("admin.integrations"))

    return render_template(
        "app.html",
        page="admin_integrations",
        settings=get_integration_settings(),
        all_teams=SERVICE_TEAMS,
        xmatters_status=get_xmatters_status(),
        zoom_status=get_zoom_status(),
    )


@admin_bp.get("/audit")
@admin_required
def audit_log():
    """Display filterable security and operational audit log."""
    event_type = request.args.get("event_type", "").strip()
    outcome = request.args.get("outcome", "").strip()
    actor = request.args.get("actor", "").strip()
    search = request.args.get("q", "").strip()
    page_num = max(1, int(request.args.get("page") or 1) if (request.args.get("page") or "").isdigit() else 1)
    per_page = 50

    logs, total = query_audit_logs(
        event_type=event_type,
        outcome=outcome,
        actor=actor,
        search=search,
        limit=per_page,
        offset=(page_num - 1) * per_page,
    )
    total_pages = max(1, (total + per_page - 1) // per_page)

    return render_template(
        "app.html",
        page="admin_audit",
        logs=logs,
        total=total,
        page_num=page_num,
        total_pages=total_pages,
        event_types=list_audit_event_types(),
        filters={"event_type": event_type, "outcome": outcome, "actor": actor, "q": search},
    )


@webhooks_bp.post("/xmatters")
def xmatters_inbound():
    """Receive and route an HMAC-verified xMatters event into the matching team queue."""
    raw_body = request.get_data(cache=True)
    signature = request.headers.get("X-xMatters-Signature") or request.headers.get("X-Hub-Signature-256")

    if not verify_xmatters_signature(raw_body, signature):
        record_audit_event(
            event_type="xmatters_webhook_rejected",
            actor_username="xmatters_webhook",
            target_type="webhook",
            target_id="/webhooks/xmatters",
            outcome="denied",
            details="Rejected xMatters webhook due to missing/invalid signature or unconfigured secret.",
        )
        return jsonify({"error": "Unauthorized webhook signature."}), 401

    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({"error": "Request body must be valid JSON."}), 400

    ticket, err, created = process_xmatters_webhook(payload)
    if err:
        return jsonify({"error": err}), 403 if "disabled" in err.lower() else 400

    return (
        jsonify(
            {
                "status": "created" if created else "existing",
                "ticket_key": ticket["ticket_key"],
                "assigned_team": ticket["team_slug"],
                "priority": ticket["priority"],
            }
        ),
        201 if created else 200,
    )


@webhooks_bp.post("/zoom")
def zoom_inbound():
    """Handle Zoom URL validation challenges and verified Zoom support events."""
    raw_body = request.get_data(cache=True)
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be valid JSON."}), 400

    if payload.get("event") == "endpoint.url_validation":
        plain_token = str((payload.get("payload") or {}).get("plainToken") or "")
        challenge_resp = build_zoom_url_validation_response(plain_token)
        if challenge_resp is None:
            return jsonify({"error": "Zoom webhook secret token is not configured."}), 401
        return jsonify(challenge_resp), 200

    signature = request.headers.get("x-zm-signature")
    timestamp = request.headers.get("x-zm-request-timestamp")
    if not verify_zoom_webhook_signature(raw_body, signature, timestamp):
        record_audit_event(
            event_type="zoom_webhook_rejected",
            actor_username="zoom_webhook",
            target_type="webhook",
            target_id="/webhooks/zoom",
            outcome="denied",
            details="Rejected Zoom webhook due to missing/invalid signature or expired timestamp.",
        )
        return jsonify({"error": "Unauthorized webhook signature."}), 401

    ticket, err, created = process_zoom_webhook(payload)
    if err:
        return jsonify({"error": err}), 403 if "disabled" in err.lower() else 400

    return (
        jsonify(
            {
                "status": "created" if created else "existing",
                "ticket_key": ticket["ticket_key"],
                "assigned_team": ticket["team_slug"],
                "priority": ticket["priority"],
            }
        ),
        201 if created else 200,
    )


# =============================================================================
# 13. FLASK APP FACTORY & CLI UTILITIES
# =============================================================================

def create_app(config_overrides: dict | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(
        __name__,
        template_folder=str(BASE_DIR / "templates"),
        static_folder=str(BASE_DIR / "static"),
    )
    app.config.update(load_config(config_overrides))

    if app.config.get("EPHEMERAL_SECRET_KEY") and not app.config.get("TESTING"):
        app.logger.warning(
            "FLASK_SECRET_KEY is not set or uses placeholder text; using an ephemeral key for this process."
        )

    app.teardown_appcontext(close_db)

    @app.before_request
    def _before_request() -> None:
        load_authenticated_user()
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if not request.path.startswith("/webhooks/"):
                submitted = request.form.get("_csrf_token") or request.headers.get("X-CSRF-Token")
                if not validate_csrf_token(submitted):
                    abort(400, description="Invalid or missing CSRF security token.")

    @app.after_request
    def _after_request(response: Response) -> Response:
        return apply_security_headers(response)

    @app.context_processor
    def _inject_template_context():
        user = g.get("current_user")
        return {
            "current_user": user,
            "csrf_token": generate_csrf_token,
            "can_access_team": can_access_team,
            "can_edit_tickets": can_edit_tickets,
            "is_admin_user": is_admin(user),
            "team_by_slug": TEAM_BY_SLUG,
            "role_definitions": ROLE_DEFINITIONS,
        }

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(tickets_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(webhooks_bp)

    def _render_error(code: int, title: str, message: str):
        return render_template("app.html", page="error", code=code, title=title, message=message), code

    @app.errorhandler(400)
    def handle_400(err):
        return _render_error(400, "Bad Request", getattr(err, "description", "Your request could not be validated."))

    @app.errorhandler(403)
    def handle_403(_exc):
        return _render_error(403, "Access Denied", "You are not authorized to view or modify this resource.")

    @app.errorhandler(404)
    def handle_404(_exc):
        return _render_error(404, "Page Not Found", "The requested service team, ticket, or page does not exist.")

    @app.errorhandler(413)
    def handle_413(_exc):
        return _render_error(413, "File Too Large", "The uploaded Excel workbook exceeds the maximum allowed size.")

    @app.errorhandler(500)
    def handle_500(_exc):
        return _render_error(500, "Internal Server Error", "An unexpected server error occurred. Details were recorded safely on the server.")

    init_db(app)
    return app


def _cli_hash_password() -> int:
    pw = getpass.getpass("Enter password (min 8 chars): ")
    confirm = getpass.getpass("Confirm password: ")
    if pw != confirm:
        print("Error: passwords do not match.", file=sys.stderr)
        return 1
    try:
        hashed = hash_password(pw)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print("\nArgon2id hash (copy into Excel password_hash column):")
    print(hashed)
    return 0


def _cli_generate_sample_excel() -> int:
    dev_password = os.environ.get("SAMPLE_DEV_PASSWORD", "LocalDev!2026#ChangeMe")
    fictional_users = [
        ("admin.user", "admin.user@example.com", "Alex Morgan", "admin", "ALL", "active", True),
        ("win.operator", "win.operator@example.com", "Dana Brooks", "operator", "windows", "active", True),
        ("win.viewer", "win.viewer@example.com", "Sam Patel", "viewer", "windows", "active", True),
        ("net.operator", "net.operator@example.com", "Chris Reed", "operator", "network", "active", True),
        ("cloud.lead", "cloud.lead@example.com", "Jordan Chen", "team_lead", "cloudops,linux", "active", True),
        ("db.operator", "db.operator@example.com", "Taylor Kim", "operator", "databases,db2", "active", True),
        ("noc.lead", "noc.lead@example.com", "Riley Alvarez", "team_lead", "noc,control-m,middleware,storage-backup", "active", True),
        ("sso.observer", "sso.observer@example.com", "Casey Rivera", "viewer", "noc", "active", False),
        ("inactive.user", "inactive.user@example.com", "Pat Quinn", "operator", "windows", "inactive", True),
    ]
    user_rows = [list(EXCEL_REQUIRED_COLUMNS)]
    for username, email, full_name, role, teams, status, has_local_pw in fictional_users:
        pw_hash = hash_password(dev_password) if has_local_pw else ""
        user_rows.append([username, email, full_name, role, teams, status, pw_hash])

    ref_rows = [["team_slug", "team_name", "code", "valid_roles", "valid_statuses"]]
    for idx, team in enumerate(SERVICE_TEAMS):
        ref_rows.append([
            team["slug"],
            team["name"],
            team["code"],
            VALID_ROLES[idx] if idx < len(VALID_ROLES) else "",
            VALID_USER_STATUSES[idx] if idx < len(VALID_USER_STATUSES) else "",
        ])

    out_path = BASE_DIR / "data" / "sample_authorized_users.xlsx"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(build_xlsx_bytes([("AuthorizedUsers", user_rows), ("Reference", ref_rows)]))
    print(f"Generated sample workbook at {out_path} ({len(fictional_users)} fictional users, Argon2id hashes only).")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Service Desk Ticket Router")
    parser.add_argument("--hash-password", action="store_true", help="Generate an Argon2id hash for Excel import.")
    parser.add_argument("--generate-sample-excel", action="store_true", help="Regenerate data/sample_authorized_users.xlsx.")
    args = parser.parse_args()

    if args.hash_password:
        raise SystemExit(_cli_hash_password())
    if args.generate_sample_excel:
        raise SystemExit(_cli_generate_sample_excel())

    flask_app = create_app()
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    flask_app.run(host=host, port=port, debug=debug)
