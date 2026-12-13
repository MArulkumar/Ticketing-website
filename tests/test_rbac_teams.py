"""Tests for server-enforced team access restrictions and role permissions."""

from __future__ import annotations

import unittest

from app import SERVICE_TEAMS, get_db
from tests import BaseAppTestCase


class TestTeamAccessAndRBAC(BaseAppTestCase):
    def _get_ticket_id_for_team(self, team_slug: str) -> int:
        with self.app.app_context():
            row = get_db().execute(
                "SELECT id FROM tickets WHERE team_slug = ? LIMIT 1", (team_slug,)
            ).fetchone()
            self.assertIsNotNone(row)
            return int(row["id"])

    def test_windows_only_user_cannot_access_other_teams_or_tickets(self):
        self.login_as("win.operator")

        # Authorized team succeeds
        ok_resp = self.client.get("/teams/windows")
        self.assertEqual(ok_resp.status_code, 200)
        self.assertIn("TKT-1001", ok_resp.data.decode("utf-8"))

        # Unauthorized teams return 403 Forbidden even on direct URL navigation
        for team in SERVICE_TEAMS:
            if team["slug"] != "windows":
                denied = self.client.get(f"/teams/{team['slug']}")
                self.assertEqual(denied.status_code, 403, f"Expected 403 for {team['slug']}")

        # Direct ticket access & POST endpoints on Network ticket must return 403
        net_ticket_id = self._get_ticket_id_for_team("network")
        self.assertEqual(self.client.get(f"/tickets/{net_ticket_id}").status_code, 403)

        csrf = self.get_csrf_token("/teams/windows")
        update_resp = self.client.post(
            f"/tickets/{net_ticket_id}/update",
            data={"_csrf_token": csrf, "status": "Resolved", "priority": "High", "team_slug": "network"},
        )
        self.assertEqual(update_resp.status_code, 403)

        zoom_resp = self.client.post(
            f"/tickets/{net_ticket_id}/zoom",
            data={"_csrf_token": csrf, "zoom_action": "create_meeting"},
        )
        self.assertEqual(zoom_resp.status_code, 403)

        # Audit log records access denials
        with self.app.app_context():
            denied_cnt = get_db().execute(
                "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'access_denied' AND actor_username = 'win.operator'"
            ).fetchone()[0]
            self.assertGreaterEqual(denied_cnt, 3)

    def test_viewer_can_view_authorized_team_but_cannot_edit(self):
        self.login_as("win.viewer")
        win_ticket_id = self._get_ticket_id_for_team("windows")

        # Can view queue and ticket detail
        queue_resp = self.client.get("/teams/windows")
        self.assertEqual(queue_resp.status_code, 200)
        detail_resp = self.client.get(f"/tickets/{win_ticket_id}")
        self.assertEqual(detail_resp.status_code, 200)
        self.assertIn("Read-Only Access", detail_resp.data.decode("utf-8"))

        # Cannot access new ticket page or post updates/zoom actions
        self.assertEqual(self.client.get("/teams/windows/tickets/new").status_code, 403)

        csrf = self.get_csrf_token("/teams/windows")
        self.assertEqual(
            self.client.post(
                f"/tickets/{win_ticket_id}/update",
                data={"_csrf_token": csrf, "status": "Closed", "priority": "Low", "team_slug": "windows"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/tickets/{win_ticket_id}/zoom",
                data={"_csrf_token": csrf, "zoom_action": "create_meeting"},
            ).status_code,
            403,
        )

    def test_non_admin_cannot_access_admin_area(self):
        self.login_as("cloud.lead")
        for path in ("/admin", "/admin/users", "/admin/import", "/admin/routing", "/admin/integrations", "/admin/audit"):
            self.assertEqual(self.client.get(path).status_code, 403)

    def test_admin_can_access_all_teams_and_admin_area(self):
        self.login_as("admin.user")
        self.assertEqual(self.client.get("/admin").status_code, 200)
        for team in SERVICE_TEAMS:
            self.assertEqual(self.client.get(f"/teams/{team['slug']}").status_code, 200)


if __name__ == "__main__":
    unittest.main()
