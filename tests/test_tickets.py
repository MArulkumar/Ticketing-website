"""Tests for ticket search/filter, creation, validated updates, CSRF, and audit trails."""

from __future__ import annotations

import unittest

from app import get_db
from tests import BaseAppTestCase


class TestTicketManagement(BaseAppTestCase):
    def test_search_and_filter_team_queue(self):
        self.login_as("win.operator")
        resp = self.client.get("/teams/windows?q=Active+Directory&status=Open&priority=High")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        self.assertIn("TKT-1001", html)

        empty_resp = self.client.get("/teams/windows?q=NoSuchTicket999")
        self.assertEqual(empty_resp.status_code, 200)
        self.assertIn("No tickets found", empty_resp.data.decode("utf-8"))

    def test_create_sample_ticket_and_update_with_audit_history(self):
        self.login_as("win.operator")
        csrf = self.get_csrf_token("/teams/windows/tickets/new")

        create_resp = self.client.post(
            "/teams/windows/tickets/new",
            data={"_csrf_token": csrf, "action": "create_sample"},
            follow_redirects=True,
        )
        self.assertEqual(create_resp.status_code, 200)
        self.assertIn("Sample service health check event", create_resp.data.decode("utf-8"))

        with self.app.app_context():
            db = get_db()
            ticket = db.execute(
                "SELECT * FROM tickets WHERE title LIKE '%Sample service health check%' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            self.assertIsNotNone(ticket)
            ticket_id = ticket["id"]
            win_op_id = db.execute("SELECT id FROM users WHERE username = 'win.operator'").fetchone()["id"]
            net_op_id = db.execute("SELECT id FROM users WHERE username = 'net.operator'").fetchone()["id"]

        # Valid update
        detail_csrf = self.get_csrf_token(f"/tickets/{ticket_id}")
        upd_resp = self.client.post(
            f"/tickets/{ticket_id}/update",
            data={
                "_csrf_token": detail_csrf,
                "status": "In Progress",
                "priority": "High",
                "assigned_to": str(win_op_id),
                "team_slug": "windows",
                "work_note": "Verified DC SYSVOL sync.",
            },
            follow_redirects=True,
        )
        self.assertEqual(upd_resp.status_code, 200)
        upd_html = upd_resp.data.decode("utf-8")
        self.assertIn("Verified DC SYSVOL sync.", upd_html)
        self.assertIn("In Progress", upd_html)

        # Invalid assignee (member of Network, not Windows) must be rejected
        bad_assignee_resp = self.client.post(
            f"/tickets/{ticket_id}/update",
            data={
                "_csrf_token": detail_csrf,
                "status": "Resolved",
                "priority": "High",
                "assigned_to": str(net_op_id),
                "team_slug": "windows",
                "work_note": "",
            },
            follow_redirects=True,
        )
        self.assertIn("not an active member", bad_assignee_resp.data.decode("utf-8"))

        # Operator (non-team_lead) cannot transfer ticket to another team
        bad_transfer_resp = self.client.post(
            f"/tickets/{ticket_id}/update",
            data={
                "_csrf_token": detail_csrf,
                "status": "In Progress",
                "priority": "High",
                "assigned_to": "",
                "team_slug": "network",
                "work_note": "",
            },
            follow_redirects=True,
        )
        self.assertIn("Only a Team Lead or Administrator", bad_transfer_resp.data.decode("utf-8"))

        with self.app.app_context():
            db = get_db()
            final_ticket = db.execute("SELECT * FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
            self.assertEqual(final_ticket["status"], "In Progress")
            self.assertEqual(final_ticket["team_slug"], "windows")
            hist = db.execute(
                "SELECT * FROM ticket_history WHERE ticket_id = ? ORDER BY id ASC", (ticket_id,)
            ).fetchall()
            self.assertGreaterEqual(len(hist), 3)
            audit = db.execute(
                "SELECT COUNT(*) FROM audit_logs WHERE target_id = ? AND event_type = 'ticket_updated'",
                (final_ticket["ticket_key"],),
            ).fetchone()[0]
            self.assertEqual(audit, 1)

    def test_missing_csrf_token_rejected(self):
        self.login_as("win.operator")
        resp = self.client.post(
            "/tickets/1/update",
            data={"status": "Closed", "priority": "Low", "team_slug": "windows"},
        )
        self.assertEqual(resp.status_code, 400)


if __name__ == "__main__":
    unittest.main()
