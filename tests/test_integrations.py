"""Tests for xMatters routing, Zoom APIs/webhooks, HMAC verification, and error handling."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import unittest
from unittest.mock import MagicMock, patch

import requests

from app import get_db, reset_zoom_token_cache
from tests import BaseAppTestCase


class TestIntegrationsAndRouting(BaseAppTestCase):
    def setUp(self) -> None:
        super().setUp()
        reset_zoom_token_cache()

    def _sign_xmatters(self, body_bytes: bytes) -> str:
        digest = hmac.new(
            b"xm-test-webhook-secret", body_bytes, hashlib.sha256
        ).hexdigest()
        return f"sha256={digest}"

    def _sign_zoom(self, body_bytes: bytes, ts: int) -> str:
        msg = f"v0:{ts}:{body_bytes.decode('utf-8')}"
        digest = hmac.new(
            b"zoom-test-webhook-secret", msg.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        return f"v0={digest}"

    def test_xmatters_webhook_rejects_invalid_signature(self):
        payload = json.dumps({"eventId": "99001", "title": "BGP peer down"}).encode("utf-8")
        resp = self.client.post(
            "/webhooks/xmatters",
            data=payload,
            content_type="application/json",
            headers={"X-xMatters-Signature": "sha256=invalid"},
        )
        self.assertEqual(resp.status_code, 401)
        with self.app.app_context():
            rejected = get_db().execute(
                "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'xmatters_webhook_rejected'"
            ).fetchone()[0]
            self.assertEqual(rejected, 1)

    def test_xmatters_webhook_routes_according_to_rules_and_is_idempotent(self):
        body = json.dumps(
            {
                "eventId": "55101",
                "title": "DB2 tablespace TS_ORDERS reached 95%",
                "description": "Automatic storage alert on DB2PROD2",
                "service": "db2-prod",
                "priority": "high",
            }
        ).encode("utf-8")
        sig = self._sign_xmatters(body)

        resp1 = self.client.post(
            "/webhooks/xmatters",
            data=body,
            content_type="application/json",
            headers={"X-xMatters-Signature": sig},
        )
        self.assertEqual(resp1.status_code, 201)
        data1 = resp1.get_json()
        self.assertEqual(data1["assigned_team"], "db2")
        self.assertEqual(data1["priority"], "High")

        # Duplicate eventId returns 200 without duplicating ticket
        resp2 = self.client.post(
            "/webhooks/xmatters",
            data=body,
            content_type="application/json",
            headers={"X-xMatters-Signature": sig},
        )
        self.assertEqual(resp2.status_code, 200)
        self.assertEqual(resp2.get_json()["ticket_key"], data1["ticket_key"])

        # Unmatched low-priority event falls back to NOC
        fallback_body = json.dumps(
            {
                "eventId": "55102",
                "title": "Unclassified telemetry heartbeat alert",
                "service": "misc-app",
                "priority": "low",
            }
        ).encode("utf-8")
        resp_fb = self.client.post(
            "/webhooks/xmatters",
            data=fallback_body,
            content_type="application/json",
            headers={"X-xMatters-Signature": self._sign_xmatters(fallback_body)},
        )
        self.assertEqual(resp_fb.status_code, 201)
        self.assertEqual(resp_fb.get_json()["assigned_team"], "noc")

    def test_zoom_url_validation_and_verified_webhook_routing(self):
        challenge_body = json.dumps(
            {"event": "endpoint.url_validation", "payload": {"plainToken": "abc123plain"}}
        ).encode("utf-8")
        val_resp = self.client.post(
            "/webhooks/zoom", data=challenge_body, content_type="application/json"
        )
        self.assertEqual(val_resp.status_code, 200)
        val_json = val_resp.get_json()
        self.assertEqual(val_json["plainToken"], "abc123plain")
        expected_enc = hmac.new(
            b"zoom-test-webhook-secret", b"abc123plain", hashlib.sha256
        ).hexdigest()
        self.assertEqual(val_json["encryptedToken"], expected_enc)

        # Stale timestamp must be rejected
        stale_ts = int(time.time()) - 900
        evt_body = json.dumps(
            {
                "event": "support.incident",
                "eventId": "77001",
                "title": "Firewall packet loss on core VPN tunnel",
                "service": "network-fw",
                "priority": "High",
            }
        ).encode("utf-8")
        stale_resp = self.client.post(
            "/webhooks/zoom",
            data=evt_body,
            content_type="application/json",
            headers={
                "x-zm-signature": self._sign_zoom(evt_body, stale_ts),
                "x-zm-request-timestamp": str(stale_ts),
            },
        )
        self.assertEqual(stale_resp.status_code, 401)

        # Fresh valid Zoom webhook routes to network
        fresh_ts = int(time.time())
        ok_resp = self.client.post(
            "/webhooks/zoom",
            data=evt_body,
            content_type="application/json",
            headers={
                "x-zm-signature": self._sign_zoom(evt_body, fresh_ts),
                "x-zm-request-timestamp": str(fresh_ts),
            },
        )
        self.assertEqual(ok_resp.status_code, 201)
        self.assertEqual(ok_resp.get_json()["assigned_team"], "network")

    @patch("app.requests.post")
    def test_zoom_meeting_creation_and_error_handling(self, mock_post):
        self.login_as("win.operator")
        with self.app.app_context():
            ticket_id = get_db().execute(
                "SELECT id FROM tickets WHERE team_slug = 'windows' LIMIT 1"
            ).fetchone()["id"]

        csrf = self.get_csrf_token(f"/tickets/{ticket_id}")

        # 1. Simulate Zoom OAuth network failure
        mock_post.side_effect = requests.RequestException("Connection reset")
        err_resp = self.client.post(
            f"/tickets/{ticket_id}/zoom",
            data={"_csrf_token": csrf, "zoom_action": "create_meeting"},
            follow_redirects=True,
        )
        self.assertEqual(err_resp.status_code, 200)
        err_html = err_resp.data.decode("utf-8")
        self.assertIn("Unable to reach Zoom OAuth service", err_html)
        self.assertNotIn("zoom-client-secret", err_html)

        # 2. Simulate successful OAuth + Zoom Meeting creation
        mock_post.side_effect = None
        oauth_resp = MagicMock(status_code=200)
        oauth_resp.json.return_value = {"access_token": "mock-zoom-token", "expires_in": 3600}
        meeting_resp = MagicMock(status_code=201)
        meeting_resp.json.return_value = {
            "id": 9988776655,
            "join_url": "https://zoom.us/j/9988776655",
        }
        mock_post.side_effect = [oauth_resp, meeting_resp]

        ok_resp = self.client.post(
            f"/tickets/{ticket_id}/zoom",
            data={"_csrf_token": csrf, "zoom_action": "create_meeting"},
            follow_redirects=True,
        )
        self.assertEqual(ok_resp.status_code, 200)
        ok_html = ok_resp.data.decode("utf-8")
        self.assertIn("9988776655", ok_html)
        self.assertIn("https://zoom.us/j/9988776655", ok_html)

    @patch("app.requests.post")
    def test_outbound_xmatters_error_handling_in_admin(self, mock_post):
        self.login_as("admin.user")
        mock_resp = MagicMock(status_code=503)
        mock_post.return_value = mock_resp

        csrf = self.get_csrf_token("/admin/integrations")
        resp = self.client.post(
            "/admin/integrations",
            data={
                "_csrf_token": csrf,
                "action": "test_xmatters",
                "test_target_group": "NOC",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        self.assertIn("HTTP 503", html)
        self.assertNotIn("xm-test-api-key", html)


if __name__ == "__main__":
    unittest.main()
