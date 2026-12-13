"""Shared test helpers for isolated Flask app instances and CSRF extraction."""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from app import EXCEL_REQUIRED_COLUMNS, build_xlsx_bytes, create_app, hash_password


_CSRF_RE = re.compile(r'name="_csrf_token"\s+value="([^"]+)"')


class BaseAppTestCase(unittest.TestCase):
    """Base TestCase providing an isolated Flask app, temp SQLite DB, and sample workbook."""

    TEST_PASSWORD = "TestPassword!2026"

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        tmp = Path(self.tmpdir.name)
        self.db_path = tmp / "test.db"
        self.managed_wb_path = tmp / "managed_users.xlsx"
        self.initial_wb_path = tmp / "initial_users.xlsx"

        pw_hash = hash_password(self.TEST_PASSWORD)
        rows = [
            list(EXCEL_REQUIRED_COLUMNS),
            ["admin.user", "admin@example.com", "Alex Admin", "admin", "ALL", "active", pw_hash],
            ["win.operator", "win.op@example.com", "Dana Win", "operator", "windows", "active", pw_hash],
            ["win.viewer", "win.view@example.com", "Sam View", "viewer", "windows", "active", pw_hash],
            ["net.operator", "net.op@example.com", "Chris Net", "operator", "network", "active", pw_hash],
            ["cloud.lead", "cloud.lead@example.com", "Jordan Lead", "team_lead", "cloudops,linux", "active", pw_hash],
            ["sso.only", "sso@example.com", "SSO User", "viewer", "noc", "active", ""],
            ["inactive.user", "inactive@example.com", "Pat Inactive", "operator", "windows", "inactive", pw_hash],
        ]
        self.initial_wb_path.write_bytes(build_xlsx_bytes([("AuthorizedUsers", rows)]))

        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key-for-unit-tests-only-32chars",
                "DATABASE_PATH": str(self.db_path),
                "MANAGED_WORKBOOK_PATH": str(self.managed_wb_path),
                "INITIAL_WORKBOOK_PATH": str(self.initial_wb_path),
                "SESSION_LIFETIME_MINUTES": 30,
                "LOGIN_MAX_ATTEMPTS": 3,
                "LOGIN_LOCKOUT_SECONDS": 60,
                "XMATTERS_WEBHOOK_SECRET": "xm-test-webhook-secret",
                "XMATTERS_BASE_URL": "https://xmatters.test.local",
                "XMATTERS_API_KEY": "xm-test-api-key",
                "ZOOM_WEBHOOK_SECRET_TOKEN": "zoom-test-webhook-secret",
                "ZOOM_ACCOUNT_ID": "zoom-acct-id",
                "ZOOM_CLIENT_ID": "zoom-client-id",
                "ZOOM_CLIENT_SECRET": "zoom-client-secret",
                "ZOOM_DEFAULT_HOST_USER": "host@example.com",
                "ZOOM_DEFAULT_CHANNEL_ID": "chan-123",
            }
        )
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def extract_csrf(self, html_bytes: bytes) -> str:
        match = _CSRF_RE.search(html_bytes.decode("utf-8", errors="ignore"))
        self.assertIsNotNone(match, "Expected CSRF hidden input in response HTML")
        return match.group(1)

    def get_csrf_token(self, path: str = "/login") -> str:
        resp = self.client.get(path)
        return self.extract_csrf(resp.data)

    def login_as(self, username: str, password: str | None = None, next_url: str = ""):
        login_url = f"/login?next={next_url}" if next_url else "/login"
        csrf = self.get_csrf_token(login_url)
        data = {
            "_csrf_token": csrf,
            "username": username,
            "password": password if password is not None else self.TEST_PASSWORD,
        }
        if next_url:
            data["next"] = next_url
        return self.client.post("/login", data=data, follow_redirects=False)

    def logout(self):
        csrf = self.get_csrf_token("/")
        return self.client.post("/logout", data={"_csrf_token": csrf}, follow_redirects=False)
