"""Tests for admin Excel import validation, preview-before-apply, and plaintext password rejection."""

from __future__ import annotations

import io
import re
import unittest

from app import EXCEL_REQUIRED_COLUMNS, build_xlsx_bytes, get_db, hash_password
from tests import BaseAppTestCase


class TestExcelImportValidation(BaseAppTestCase):
    def _upload_workbook(self, raw_bytes: bytes, filename: str = "users.xlsx"):
        csrf = self.get_csrf_token("/admin/import")
        return self.client.post(
            "/admin/import",
            data={"_csrf_token": csrf, "workbook": (io.BytesIO(raw_bytes), filename)},
            content_type="multipart/form-data",
        )

    def test_valid_import_previews_then_applies_atomically(self):
        self.login_as("admin.user")
        pw_hash = hash_password("NewOperator!2026")
        wb_bytes = build_xlsx_bytes(
            [
                (
                    "AuthorizedUsers",
                    [
                        list(EXCEL_REQUIRED_COLUMNS),
                        ["db2.newuser", "db2.new@example.com", "Morgan Lee", "operator", "db2,databases", "active", pw_hash],
                        # Update existing user win.viewer -> operator without blanking existing password hash
                        ["win.viewer", "win.view@example.com", "Sam View", "operator", "windows,linux", "active", ""],
                    ],
                )
            ]
        )

        preview_resp = self._upload_workbook(wb_bytes)
        self.assertEqual(preview_resp.status_code, 200)
        html = preview_resp.data.decode("utf-8")
        self.assertIn("Validation Preview", html)
        self.assertIn("db2.newuser", html)
        self.assertIn("role: viewer -&gt; operator", html)

        # Before confirmation, new user must NOT yet exist in DB
        with self.app.app_context():
            exists_before = get_db().execute(
                "SELECT id FROM users WHERE username = 'db2.newuser'"
            ).fetchone()
            self.assertIsNone(exists_before)

        token_match = re.search(r'name="confirm_token"\s+value="([^"]+)"', html)
        self.assertIsNotNone(token_match)
        confirm_csrf = self.extract_csrf(preview_resp.data)

        apply_resp = self.client.post(
            "/admin/import/confirm",
            data={"_csrf_token": confirm_csrf, "confirm_token": token_match.group(1)},
            follow_redirects=True,
        )
        self.assertEqual(apply_resp.status_code, 200)
        self.assertIn("Excel import applied", apply_resp.data.decode("utf-8"))

        with self.app.app_context():
            db = get_db()
            new_user = db.execute("SELECT * FROM users WHERE username = 'db2.newuser'").fetchone()
            self.assertIsNotNone(new_user)
            updated_viewer = db.execute("SELECT * FROM users WHERE username = 'win.viewer'").fetchone()
            self.assertEqual(updated_viewer["role"], "operator")
            self.assertTrue(updated_viewer["password_hash"].startswith("$argon2"))

        # Newly imported user can sign in with their hashed password
        self.logout()
        login_resp = self.login_as("db2.newuser", password="NewOperator!2026")
        self.assertEqual(login_resp.status_code, 302)

    def test_rejects_plaintext_password_invalid_role_unknown_team_and_missing_columns(self):
        self.login_as("admin.user")

        # 1. Missing required columns
        bad_cols = build_xlsx_bytes([("AuthorizedUsers", [["username", "email"], ["a.user", "a@example.com"]])])
        resp_cols = self._upload_workbook(bad_cols)
        self.assertIn("Missing required column", resp_cols.data.decode("utf-8"))

        # 2. Invalid rows (plaintext password, invalid role, unknown team, duplicate username)
        bad_rows = build_xlsx_bytes(
            [
                (
                    "AuthorizedUsers",
                    [
                        list(EXCEL_REQUIRED_COLUMNS),
                        ["bad.plain", "plain@example.com", "Plain User", "operator", "windows", "active", "MyPlaintextPass123"],
                        ["bad.role", "role@example.com", "Bad Role", "supergod", "windows", "active", ""],
                        ["bad.team", "team@example.com", "Bad Team", "operator", "nonexistent-team", "active", ""],
                        ["win.operator", "net.op@example.com", "Dup Email", "operator", "windows", "active", ""],
                    ],
                )
            ]
        )
        resp_rows = self._upload_workbook(bad_rows)
        self.assertEqual(resp_rows.status_code, 200)
        html = resp_rows.data.decode("utf-8")
        self.assertIn("Plaintext or invalid password_hash rejected", html)
        self.assertIn("Invalid role", html)
        self.assertIn("Unknown team", html)
        self.assertIn("already assigned to existing user", html)
        # Ensure confirm button is NOT offered because 0 valid rows
        self.assertNotIn("Confirm &amp; Apply", html)

        # Ensure existing win.operator was NOT silently overwritten
        with self.app.app_context():
            op = get_db().execute("SELECT email FROM users WHERE username = 'win.operator'").fetchone()
            self.assertEqual(op["email"], "win.op@example.com")

    def test_rejects_non_xlsx_file(self):
        self.login_as("admin.user")
        resp = self._upload_workbook(b"username,email\nfake,fake@example.com", filename="users.csv")
        self.assertEqual(resp.status_code, 400)
        self.assertIn(".xlsx", resp.data.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
