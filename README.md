# Service Desk Ticket Router (xMatters & Zoom)

A secure, responsive, server-rendered web application for routing and managing IT support tickets across **xMatters**, **Zoom**, and ten operational service teams.

---

## Backend Framework Choice: Why Flask?

This application uses **Flask** (Python) with server-rendered **HTML5 + CSS** ([templates/app.html](templates/app.html) and [static/css/styles.css](static/css/styles.css)) and **SQLite** (upgradeable to PostgreSQL in production).

- **Explicit Security Boundaries**: Every route uses explicit server-side authorization decorators (`@login_required`, `@team_access_required`, `@edit_permission_required`, `@admin_required`) and centralized CSRF + security-header middleware, making access control easy to audit.
- **Minimal Attack Surface**: Single-file Python backend ([app.py](app.py)), single-file HTML template ([templates/app.html](templates/app.html)), no client-side JavaScript framework dependencies, strict Content Security Policy (`default-src 'self'`), and Argon2id password verification.
- **Focused Integration Footprint**: Ideal for a lightweight ticket router and webhook receiver connecting xMatters REST/webhooks and Zoom Server-to-Server OAuth APIs without unnecessary boilerplate.

---

## Project Structure

```text
e:\web\
├── .env.example                    # Example environment configuration (placeholders only)
├── .gitignore
├── README.md
├── requirements.txt
├── app.py                          # Complete Flask backend, services, routes, & CLI tools
├── templates\
│   └── app.html                    # Complete semantic HTML5 template for all views
├── static\
│   └── css\
│       └── styles.css              # Responsive, accessible high-contrast stylesheet
├── data\
│   └── sample_authorized_users.xlsx # Sample workbook (fictional users + Argon2id hashes only)
├── docs\
│   └── OPERATIONS_GUIDE.md         # Database, RBAC, routing, xMatters/Zoom, & production checklist
└── tests\
    ├── __init__.py                 # Isolated app/DB test fixture
    ├── test_auth.py                # Auth, auto-logout, lockout, session timeout, headers
    ├── test_rbac_teams.py          # Team isolation & role permission enforcement
    ├── test_tickets.py             # Search/filter, ticket updates, history, CSRF
    ├── test_excel_import.py        # Excel validation, preview-before-apply, plaintext rejection
    └── test_integrations.py        # xMatters & Zoom webhooks, routing rules, error handling
```

---

## Local Development Setup & Run

1. **Create and activate a virtual environment** (recommended):
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
2. **Install dependencies**:
   ```powershell
   pip install -r requirements.txt
   ```
3. **Configure environment variables**:
   ```powershell
   Copy-Item .env.example .env
   ```
   Edit `.env` and set a strong `FLASK_SECRET_KEY` (and optional sandbox xMatters/Zoom values). Never commit `.env`.
4. **Start the application**:
   ```powershell
   python app.py
   ```
   Open `http://127.0.0.1:5000` in your browser.

---

## Sample Local Accounts (Fictional Data Only)

On first startup, the database initializes `instance/servicedesk.db`, seeds 10 sample tickets (one per service team), default routing rules, and imports fictional users from `data/sample_authorized_users.xlsx` into `instance/authorized_users.xlsx`.

All local-password sample accounts use the development password `LocalDev!2026#ChangeMe` (stored **only** as Argon2id hashes in Excel — never plaintext). **Replace or deactivate all sample accounts before any shared or production deployment.**

| Username | Password | Role | Status | Authorized Teams |
|---|---|---|---|---|
| `admin.user` | `LocalDev!2026#ChangeMe` | `admin` | `active` | All 10 teams |
| `win.operator` | `LocalDev!2026#ChangeMe` | `operator` | `active` | `windows` |
| `win.viewer` | `LocalDev!2026#ChangeMe` | `viewer` | `active` | `windows` |
| `net.operator` | `LocalDev!2026#ChangeMe` | `operator` | `active` | `network` |
| `cloud.lead` | `LocalDev!2026#ChangeMe` | `team_lead` | `active` | `cloudops`, `linux` |
| `db.operator` | `LocalDev!2026#ChangeMe` | `operator` | `active` | `databases`, `db2` |
| `noc.lead` | `LocalDev!2026#ChangeMe` | `team_lead` | `active` | `noc`, `control-m`, `middleware`, `storage-backup` |
| `sso.observer` | *(None — SSO-only)* | `viewer` | `active` | `noc` |
| `inactive.user` | `LocalDev!2026#ChangeMe` *(blocked)* | `operator` | `inactive` | `windows` |

### Helper CLI Commands
- Generate an Argon2id hash for an Excel row:
  ```powershell
  python app.py --hash-password
  ```
- Regenerate `data/sample_authorized_users.xlsx`:
  ```powershell
  python app.py --generate-sample-excel
  ```

---

## Running the Automated Tests

Run all 24 tests with `unittest`:
```powershell
python -m unittest discover -s tests -v
```

For full database schema, role permissions, routing rules, xMatters/Zoom setup, and production prerequisites, see [docs/OPERATIONS_GUIDE.md](docs/OPERATIONS_GUIDE.md).
