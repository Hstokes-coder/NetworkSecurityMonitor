# Claude Code Development Log

This log records how Claude Code (Anthropic's agentic coding CLI) was used to build the Network
Security Monitor. Each entry covers what was requested, what Claude inspected and decided, the
changes it made, and how they were verified.

**Ground rules for this project**

- Work in phases. Explain the plan before changing anything.
- Ask for approval before installing system software, deploying, or pushing to GitHub.
- Never expose or commit credentials. DEBUG must be secure in production.
- Use sample or authorized lab network data only.

---

## Phase 1: Project Foundation (2026-12-03)

### Request

Inspect the existing Django scaffold, check for PostgreSQL, register the `monitor` app, set up
secure environment-based configuration, build the initial dashboard and navigation, write the
README and this log, then run tests and system checks.

### Inspection findings

- Django 6.1.4 project (`config/`) and app (`monitor/`) existed as default scaffolding. Python 3.14.7 in `.venv`.
- `requirements.txt` already included `psycopg` 3, `python-dotenv`, `requests` and `mcp`. `pip check` found no broken requirements.
- PostgreSQL 18.1 was already installed (`/Library/PostgreSQL/18`) and accepting connections on port 5432, so no system install was needed.
- **Security issue found:** `settings.py` contained the generated `django-insecure-…` secret key and
  `DEBUG = True`. No commits existed yet, so both were moved to environment variables before the
  first commit, and the key never entered Git history.

### Plan approved by the developer

Secure settings → `.env`/`.env.example` → PostgreSQL role and database → dashboard skeleton → docs → tests → local commit (no push).

### Changes made

| File | Change |
|---|---|
| `config/settings.py` | Reads all secrets and config from the environment via `python-dotenv`. DEBUG defaults to `False`. Startup fails if `DJANGO_SECRET_KEY` is missing in production. Uses PostgreSQL, with an opt-in SQLite fallback. `monitor` app registered. Template and static directories configured. AbuseIPDB settings stubbed. Production security headers, cookies and HSTS turn on when DEBUG is off. |
| `.env` (git-ignored, mode 600) | Generated a new Django secret key and a random database password. |
| `.env.example` | Placeholder-only template that is committed. |
| `.gitignore` | Extended to cover `.env.*`, keys, `staticfiles/`, `media/`, `uploads/`, logs and IDE folders. |
| `config/urls.py`, `monitor/urls.py`, `monitor/views.py` | Namespaced routes: Dashboard, Network Logs, Findings, IP Reputation, Reports. |
| `templates/base.html`, `templates/monitor/*.html` | Sidebar layout with active-link highlighting, a dashboard with stat cards, a recent-findings table with an empty state, a risk-level breakdown, and placeholder pages. |
| `static/css/main.css` | Dark "SOC console" theme, color-coded risk badges, responsive layout. No external CDN. |
| `monitor/tests.py` | Page rendering, navigation, dashboard content, app registration, no hardcoded secret key, DEBUG off by default with hardening enabled, and refusal to start without a secret key. |
| `README.md` | Overview, setup, environment variables, security notes, testing, roadmap. |

### Decisions and rationale

- **Least-privilege database role.** The app uses a dedicated `nsm_user` instead of `postgres`. Claude
  generated the SQL and the developer ran it with `psql`, so Claude never saw or stored the superuser password.
- **`CREATEDB` for the local role only.** Django's test runner needs it to create `test_network_security_monitor`.
  The production role will not have it.
- **The settings tests run in a subprocess** with a controlled environment, so they check the real
  production defaults rather than the developer's local `.env`.
- **The dashboard shows empty states, not fake numbers.** Real metrics arrive with the Phase 2 models.

### Guided database setup (step by step, at the developer's request)

| Step | What happened | Result |
|---|---|---|
| 1. Is PostgreSQL installed? | Checked `/Library/PostgreSQL`, the binary architecture and Homebrew | PostgreSQL 18.1 (EDB installer), universal binary that runs natively on arm64 (M1). No Homebrew copy, no install needed. |
| 2. Is the server running? | `pg_isready`, process list, `launchctl` | Accepting connections on `localhost:5432`. Runs as the `postgres` system account and starts at boot (`postgresql-18`). |
| 3. Create the role and database | Claude generated a SQL script (mode 600) with a random password matching `.env`. The developer ran it with `psql -U postgres`. | `nsm_user` (not a superuser, CREATEDB only) and `network_security_monitor` (UTF8, owned by `nsm_user`). Script securely deleted afterwards. |
| 4. Secure credentials in `.env` | Checked permissions, gitignore and tracking status. Scanned every committable file for the real secret values. | `.env` is mode 600, ignored and untracked. All DB settings present. 0 files contain a secret. |
| 5. Django uses PostgreSQL | Introspected `django.db.connection` | Engine `postgresql`, database `network_security_monitor`, user `nsm_user`. A leftover empty `db.sqlite3` from the initial scaffold was removed. |
| 6. Migrations | `showmigrations`, `migrate` | 18 applied, 0 pending, 10 tables created in PostgreSQL. |
| 7. Tests on PostgreSQL | `manage.py test -v 2` | **7/7 passed.** The test database was created and dropped automatically. |
| 8. Dashboard | Ran the development server and requested every route | All 5 pages return 200, CSS 200, `/admin/` 302 to login, unknown routes 404. `X-Frame-Options: DENY`, `nosniff` and `same-origin` referrer headers present. No server errors. |

**Problem encountered and fixed:** The first attempt to run `psql` used Claude Code's `!` command prefix and failed
with `fe_sendauth: no password supplied`. Commands run that way can't read keyboard input, so the
password prompt received nothing. The developer ran the same command in a separate Terminal window instead,
which also kept the superuser password out of the Claude session.

### Verification

| Check | Result |
|---|---|
| `python manage.py test` (PostgreSQL) | 7 tests, all passing |
| `python manage.py check` | No issues |
| `check --deploy` (DEBUG off, production-style environment) | First run flagged `mail.E001` (console email backend in production). Fixed by making the backend configurable via `DJANGO_EMAIL_BACKEND`, defaulting to SMTP when DEBUG is off. One remaining warning, `security.W021` (HSTS preload), is left as a deliberate opt-in because preload-list submission is hard to reverse. It will be revisited once there is a permanent domain. |
| Secret scan before commit | No real secret values in any committed file; `.env` untracked |

---

## Roadmap

| Phase | Scope |
|---|---|
| 2 | Models (`LogUpload`, `NetworkEvent`, `Finding`), CSV upload and parsing, detection rules, findings UI |
| 3 | AbuseIPDB client with caching and rate-limit handling, IP reputation page |
| 4 | MCP server: `get_alerts`, `list_findings`, `check_ip`, `update_finding_status` |
| 5 | Agent Skill for security findings reports |
| 6 | Production deployment (managed PostgreSQL, static files, secrets on the host) |
