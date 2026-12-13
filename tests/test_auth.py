"""Tests for dashboard tiles, authentication, session expiration, lockout, and CSRF/redirect safety."""

from __future__ import annotations

import html
import time
import unittest

from app import SERVICE_TEAMS, get_db
from tests import BaseAppTestCase


class TestAuthenticationAndDashboard(BaseAppTestCase):
    def test_dashboard_displays_all_ten_tiles_and_buttons(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        body = html.unescape(resp.data.decode("utf-8"))
        for team in SERVICE_TEAMS:
            self.assertIn(team["name"], body)
            self.assertIn(f"/teams/{team['slug']}", body)
        # Sensitive ticket counts or private ticket titles must not appear before sign-in
        self.assertNotIn("TKT-1001", body)
        self.assertNotIn("open ticket", body)

    def test_unauthenticated_team_access_prompts_login(self):
        resp = self.client.get("/teams/windows", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])
        self.assertIn("next=/teams/windows", resp.headers["Location"])

    def test_valid_login_and_logout(self):
        resp = self.login_as("win.operator")
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["Location"], "/")

        dash = self.client.get("/")
        self.assertIn("Dana Win", dash.data.decode("utf-8"))

        out_resp = self.logout()
        self.assertEqual(out_resp.status_code, 302)
        # After logout, protected route redirects to login again
        after = self.client.get("/teams/windows", follow_redirects=False)
        self.assertEqual(after.status_code, 302)
        self.assertIn("/login", after.headers["Location"])

    def test_invalid_password_triggers_lockout_and_audit(self):
        for _ in range(3):
            resp = self.login_as("win.operator", password="WrongPassword!")
            self.assertEqual(resp.status_code, 200)

        # Even valid password is blocked while locked out
        locked_resp = self.login_as("win.operator", password=self.TEST_PASSWORD)
        self.assertEqual(locked_resp.status_code, 200)
        self.assertIn("temporarily locked", locked_resp.data.decode("utf-8").lower())

        with self.app.app_context():
            cnt = get_db().execute(
                "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'login_failure' AND actor_username = 'win.operator'"
            ).fetchone()[0]
            self.assertGreaterEqual(cnt, 4)

    def test_inactive_and_sso_only_accounts_cannot_local_login(self):
        inactive_resp = self.login_as("inactive.user")
        self.assertEqual(inactive_resp.status_code, 200)
        self.assertIn("inactive", inactive_resp.data.decode("utf-8").lower())

        sso_resp = self.login_as("sso.only", password="AnyPassword123!")
        self.assertEqual(sso_resp.status_code, 200)
        self.assertIn("sso", sso_resp.data.decode("utf-8").lower())

    def test_session_expiration_enforced_server_side(self):
        self.login_as("win.operator")
        with self.client.session_transaction() as sess:
            sess["last_activity_ts"] = int(time.time()) - (31 * 60)

        resp = self.client.get("/teams/windows", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])

        with self.app.app_context():
            expired = get_db().execute(
                "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'session_expired'"
            ).fetchone()[0]
            self.assertEqual(expired, 1)

    def test_open_redirect_prevented_on_login(self):
        resp = self.login_as("win.operator", next_url="https://evil.example/phish")
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["Location"], "/")

    def test_security_headers_and_no_secret_exposure(self):
        resp = self.client.get("/")
        self.assertIn("Content-Security-Policy", resp.headers)
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        body = resp.data.decode("utf-8")
        self.assertNotIn("xm-test-api-key", body)
        self.assertNotIn("zoom-client-secret", body)

    def test_auto_logout_when_leaving_tile_back_to_dashboard(self):
        # Sign in with next=/teams/windows (entering the Windows tile)
        login_resp = self.login_as("win.operator", next_url="/teams/windows")
        self.assertEqual(login_resp.status_code, 302)
        self.assertEqual(login_resp.headers["Location"], "/teams/windows")

        tile_resp = self.client.get("/teams/windows")
        self.assertEqual(tile_resp.status_code, 200)
        self.assertIn("Dana Win", tile_resp.data.decode("utf-8"))

        # Navigating out of the tile back to Dashboard (/) automatically signs out
        dash_resp = self.client.get("/")
        self.assertEqual(dash_resp.status_code, 200)
        dash_html = dash_resp.data.decode("utf-8")
        self.assertIn("automatically signed out", dash_html.lower())
        self.assertNotIn("Dana Win", dash_html)
        self.assertIn("Sign-in required", dash_html)

        # Clicking the tile again must prompt for sign-in
        reenter_resp = self.client.get("/teams/windows", follow_redirects=False)
        self.assertEqual(reenter_resp.status_code, 302)
        self.assertIn("/login", reenter_resp.headers["Location"])

        with self.app.app_context():
            cnt = get_db().execute(
                "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'auto_logout' AND actor_username = 'win.operator'"
            ).fetchone()[0]
            self.assertEqual(cnt, 1)


if __name__ == "__main__":
    unittest.main()
