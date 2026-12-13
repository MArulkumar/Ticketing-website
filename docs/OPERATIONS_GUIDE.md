# Operations, Security & Integration Guide

## 1. Database Setup

By default, the application stores transactional data in SQLite at `DATABASE_PATH` (`instance/servicedesk.db`), initialized automatically by `init_db(app)` in `app.py` with `PRAGMA foreign_keys = ON`.

### Tables
- **`users`**: User identity, `role`, `status` (`active`/`inactive`), `password_hash` (Argon2id/PBKDF2), `session_version` (incremented on privilege/status/password changes to revoke existing sessions), `failed_login_attempts`, and `locked_until`.
- **`user_teams`**: Many-to-many team memberships (`user_id`, `team_slug`).
- **`tickets`**: Ticket metadata (`ticket_key`, `external_event_id`, `title`, `description`, `source_system`, `priority`, `status`, `team_slug`, `assigned_to_user_id`, `zoom_meeting_id`, `zoom_join_url`, `created_by`, `created_at`, `updated_at`).
- **`ticket_history`**: Chronological per-field change log and work notes (`actor_username`, `action`, `field_name`, `old_value`, `new_value`, `note`, `created_at`).
- **`routing_rules`**: Ordered rules matching inbound xMatters/Zoom payloads to target service teams.
- **`integration_settings`**: Non-secret operational toggles (`default_fallback_team`, `xmatters_inbound_enabled`, `zoom_inbound_enabled`).
- **`audit_logs`**: Immutable security and operations log (`login_success`, `login_failure`, `logout`, `session_expired`, `access_denied`, `ticket_created`, `ticket_updated`, `ticket_assigned`, `excel_import_*`, `routing_rule_*`, `xmatters_webhook_*`, `zoom_*`, `integration_error`).

### Backup & Production Scaling
- Back up both `DATABASE_PATH` and `MANAGED_WORKBOOK_PATH` regularly.
- For high-concurrency multi-worker production deployments, replace the SQLite connection layer in `app.py` with PostgreSQL (`psycopg` / SQLAlchemy) behind a WSGI server (`gunicorn` on Linux or `waitress` on Windows).

---

## 2. User Roles & Permissions

| Capability | `viewer` | `operator` | `team_lead` | `admin` |
|---|---|---|---|---|
| Sign in & view Dashboard | Yes | Yes | Yes | Yes |
| View tickets in authorized teams | Yes | Yes | Yes | All 10 teams |
| View tickets in unauthorized teams | **403 Denied** | **403 Denied** | **403 Denied** | N/A |
| Create/update tickets & assignees | **403 Denied** | Authorized teams | Authorized teams | All teams |
| Trigger Zoom meetings & Team Chat | **403 Denied** | Authorized teams | Authorized teams | All teams |
| Transfer ticket to another team | **403 Denied** | **403 Denied** | Yes | Yes |
| Admin Area (Excel import, users, routing, audit) | **403 Denied** | **403 Denied** | **403 Denied** | Yes |

### Canonical Team Slugs
`windows`, `cloudops`, `network`, `storage-backup`, `linux`, `databases`, `middleware`, `control-m`, `db2`, `noc`.

---

## 3. Administrator-Managed Excel Workbook

The active workbook is persisted at `MANAGED_WORKBOOK_PATH` (`instance/authorized_users.xlsx`). Administrators can import updates via **Administration → Excel Import** (`/admin/import`), preview every addition/update/rejection, and confirm before changes are committed.

### Required Columns (`AuthorizedUsers` sheet)
| Column | Validation Rules |
|---|---|
| `username` | Required, unique, 3–64 chars (`a-z`, `0-9`, `.`, `_`, `-`). |
| `email` | Required, unique, valid email format. |
| `full_name` | Required, max 120 characters. |
| `role` | `viewer`, `operator`, `team_lead`, or `admin`. |
| `teams` | Comma-separated team slugs or display names (e.g. `windows,linux` or `Storage & Backup`). `ALL` permitted for `admin`. |
| `status` | `active` or `inactive`. |
| `password_hash` | Must be an Argon2id (`$argon2id$...`) or PBKDF2 (`pbkdf2:sha256:...`) hash, or blank (preserves existing hash / configures SSO-only). **Plaintext strings are strictly rejected.** |

### Security Protections on Excel Handling
- Uses `defusedxml` (and bounded XML sizes / row caps) to mitigate XXE and Zip-bomb attacks.
- Rejects non-`.xlsx` files and missing columns before row processing.
- Never silently overwrites existing users: displays field-level diffs and requires explicit two-step confirmation bound to the admin's user ID and CSRF token.
- Neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@`) on workbook export.

---

## 4. Routing Rules

Inbound events from xMatters and Zoom are evaluated against active rows in `routing_rules` ordered by `priority_order ASC`:
- **Source Filter**: `ALL`, `xMatters`, or `Zoom`.
- **Match Field**: `service`, `title`, `description`, `category`, `priority`, or `source`.
- **Match Operator**: `contains` (case-insensitive), `equals`, `starts_with`, or `regex`.
- **Target Team & Priority Override**: Routes to `target_team_slug` and optionally overrides priority.
- **Fallback**: If no active rule matches, routes to `default_fallback_team` (default: `noc`).

Administrators can add, enable/disable, delete, and simulate routing rules at `/admin/routing`.

---

## 5. xMatters Configuration

### Inbound Webhook (`POST /webhooks/xmatters`)
1. Configure an outbound webhook step in your xMatters Integration Builder / Flow Designer targeting:
   `https://<your-domain>/webhooks/xmatters`
2. Set `XMATTERS_WEBHOOK_SECRET` in the server environment and configure xMatters to sign the raw JSON request body using HMAC-SHA256 in the `X-xMatters-Signature: sha256=<hex>` header.
3. Expected JSON fields: `eventId`, `title` (or `summary`), `description`, `service` (or `ci`), `category`, `priority`. Duplicate `eventId` deliveries are handled idempotently.

### Outbound API
- Set `XMATTERS_BASE_URL` (e.g., `https://your-org.xmatters.com`) and either `XMATTERS_API_KEY` or `XMATTERS_USERNAME` + `XMATTERS_PASSWORD` in server environment variables.
- Requests target `POST {XMATTERS_BASE_URL}/api/xm/1/events`.

---

## 6. Zoom Configuration

### Server-to-Server OAuth App
1. In the **Zoom App Marketplace**, create a **Server-to-Server OAuth** app.
2. Assign minimal required scopes:
   - `meeting:write:admin` (or `meeting:write`) — for creating incident bridge meetings (`POST /v2/users/{userId}/meetings`)
   - `chat_message:write` — for posting ticket updates to Team Chat (`POST /v2/chat/users/me/messages`)
3. Set `ZOOM_ACCOUNT_ID`, `ZOOM_CLIENT_ID`, `ZOOM_CLIENT_SECRET`, `ZOOM_DEFAULT_HOST_USER`, and `ZOOM_DEFAULT_CHANNEL_ID` in server environment variables.

### Inbound Webhook (`POST /webhooks/zoom`)
1. Point Zoom Event Subscriptions to `https://<your-domain>/webhooks/zoom` and set `ZOOM_WEBHOOK_SECRET_TOKEN`.
2. The endpoint handles Zoom's documented `endpoint.url_validation` HMAC-SHA256 challenge and verifies `x-zm-signature` + `x-zm-request-timestamp` (5-minute replay window) on all event deliveries.

---

## 7. Production Deployment Assumptions & Required Organization Inputs

Before deploying to production, the organization must supply and confirm:
1. **TLS & Reverse Proxy**: Deploy behind HTTPS (TLS 1.2+) with `SESSION_COOKIE_SECURE=true` and a cryptographically random `FLASK_SECRET_KEY` (≥32 bytes) managed via a secret manager.
2. **SSO / Identity Provider (Recommended)**: If replacing local passwords with corporate SSO (OIDC/SAML/authenticating proxy), supply the identity provider metadata or trusted proxy header (`SSO_TRUSTED_HEADER_ENABLED=true` ONLY when direct app-port access is firewalled to the proxy).
3. **xMatters Tenant Details**: Production `XMATTERS_BASE_URL`, service API key/account, shared HMAC webhook secret, and agreed JSON payload field mappings (`service` / `ci` / `recipient`).
4. **Zoom Account & Scopes**: Approved Server-to-Server OAuth credentials (`ZOOM_ACCOUNT_ID`, `ZOOM_CLIENT_ID`, `ZOOM_CLIENT_SECRET`), licensed Zoom host user (`ZOOM_DEFAULT_HOST_USER`), target Team Chat channel ID(s), and `ZOOM_WEBHOOK_SECRET_TOKEN`.
5. **Authorized User Roster**: Initial administrator-approved Excel workbook with real organizational users, team assignments, and Argon2id hashes (or blank hashes for SSO-only accounts), replacing all fictional sample accounts.
6. **Routing Policy Sign-Off**: Team-by-team confirmation of routing keywords/regex patterns, priority escalation rules, and NOC fallback behavior.
7. **Database & Retention Policy**: Backup schedule, audit log retention period, and whether SQLite should be swapped for managed PostgreSQL for multi-instance high availability.
