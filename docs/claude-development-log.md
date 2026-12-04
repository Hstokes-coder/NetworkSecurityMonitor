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

## Phase 2: Logs, Detection and Findings (2026-12-03)

Phase 2 was carried out one step at a time. Each step was approved and committed separately.

### Step 1: Data models (commit `aa63bd5`)

- `LogUpload` stores a SHA-256 fingerprint so duplicate imports are rejected. `NetworkEvent` has a database
  check on port ranges and indexes for the queries the rules run. `Finding` stores risk as an integer so it
  sorts by severity, and has a once-per-rule/source/upload constraint.
- **Added beyond the original plan:** `FindingStatusChange`, an audit trail written atomically by
  `Finding.set_status()`. Claude suggested it so that changes made in Phase 4 by the MCP agent
  (`actor='mcp-agent'`) are recorded alongside human changes. The admin site makes status read-only, so it
  cannot bypass the audit trail.
- Tests: 8 new (15 total).

### Step 2: CSV parser and synthetic data (commit `8f5fba2`)

- `monitor/parsers.py` checks the file before reading rows: type, size (checked against the bytes actually
  read, not just the size the client reports), UTF-8 encoding, binary content, required columns and
  duplicate fingerprint. It then validates each row and skips bad rows with a line-numbered error. The
  import is a single transaction using `bulk_create`.
- **Edge cases Claude caught during self-review before testing:** `str.isdigit()` accepts characters like
  `'²'` that `int()` rejects (now restricted to ASCII digits); a `bytes_sent` value over PostgreSQL's bigint
  limit would have aborted the whole import (now rejected per row); and two concurrent uploads of the same
  file could hit the unique constraint (now caught and reported as a duplicate).
- `sample_data/generate_lab_logs.py` uses a fixed seed and writes 384 rows of synthetic traffic with four
  planted scenarios, plus a 7-row file with 5 deliberate errors. A script verified that every IP address is
  in 10.10.0.0/24 or an RFC 5737 documentation range.
- Tests: 11 new (26 total).

### Step 3: Detection rules (developer-approved thresholds)

**Request:** port scan, potential brute force, sensitive port and large transfer detection; configurable
thresholds and time windows; automatic findings; no duplicates; links to events; first and last seen;
tests including false positives; a clear distinction between suspicious activity and confirmed attacks;
connection to the dashboard and findings pages.

**Design decisions**

| Decision | Rationale |
|---|---|
| A **`verdict` field** (Suspicious activity / Confirmed attack), separate from `status` | Status tracks the workflow; verdict tracks the conclusion. Automated rules can only create *Suspicious* findings. Confirming requires `set_verdict()`, which is audited. A false positive withdraws confirmation, and a false positive cannot be confirmed. |
| Hedged titles ("Possible", "Potential", "Unusually") and a review note in every description | The wording never claims more than the log shows. For example, the brute-force description says firewall logs cannot show whether any attempt succeeded. |
| A **sliding-window** helper shared by three rules | Each window update is incremental (a running port counter, attempt count or byte sum), so each group is processed in a single pass. Only events inside a qualifying window are linked as evidence. |
| Brute force grouped by **(source, target, port)** | A port scan touches each port once, so it does not also produce a brute-force finding. A test covers this. |
| Detection runs **inside the import transaction** | An import never ends up with events but missing findings. |
| Re-runs skip existing findings rather than updating them | Analyst status changes are never overwritten. |
| `import_logs` and `run_detection` management commands | Data can be loaded before the web upload form exists (Step 4). |

**Dry run before building the UI.** The rules were run on the sample file inside a rolled-back transaction.
They produced exactly the 5 planted findings: port scan (High), SSH brute force (Critical), external RDP
(High), internal Telnet (Medium) and a 760 MB transfer (High). Nothing fired on the 300 rows of
background traffic.

**UI connected:** the dashboard shows live counts (events, open findings, open Critical/High, confirmed
attacks), a risk breakdown with links into filtered lists, recent findings and recent uploads. The findings
list has search and filters for risk, status, verdict and rule, plus pagination; invalid filter values are
ignored. The detail page shows a suspicious/confirmed banner, metadata, the triggering events and the audit
trail. The logs page lists uploads with expandable row errors.

**Testing:** 36 new tests (**62 total, all passing on PostgreSQL**).
- Each rule has a firing case and false-positive cases:
  - port scan: 19 ports (just under the threshold), a slow scan outside the window, many connections to one
    port, ports spread across hosts, and only burst events being linked;
  - brute force: allowed SSH sessions, denials spread over hours, and a port scan not causing a brute-force finding;
  - sensitive ports: a blocked RDP attempt and ordinary ports;
  - large transfer: 450 MB, the same volume spread over a day, volume split across destinations, and a denied transfer.
- Configurable threshold and window overrides, idempotent re-runs that preserve analyst changes, an exact
  match on the sample file, verdict rules, and page tests.
- A test run showed one Django warning: the logs page paginated an unordered queryset, because a `Count`
  annotation drops the model's default ordering. Claude fixed it with an explicit `order_by`.

**End-to-end check on the development database:** both sample files were imported with `import_logs`.
Re-importing was rejected as a duplicate, and `run_detection` created 0 new findings. All pages returned
200, a missing finding returned 404, and the dashboard showed 386 events, 5 open findings, 4 Critical/High
and 0 confirmed. CSV-derived text was rendered HTML-escaped.

**Known limitations** (also in the README): detection is per upload, uses fixed thresholds with no baseline,
detects vertical scans only, cannot see authentication outcomes, has no allowlist for sensitive ports, and
classifies internal vs. external only by RFC 1918 ranges.

**Open item flagged by Claude:** pages are still publicly accessible. Authentication must be added in Step 4,
before any deployment, because findings reveal internal network details.

---

## Roadmap

| Phase | Scope |
|---|---|
| 2 | ✅ Steps 1–3: models, CSV parsing, detection rules, findings UI. Step 4: web upload, status and verdict actions, authentication |
| 3 | AbuseIPDB client with caching and rate-limit handling, IP reputation page |
| 4 | MCP server: `get_alerts`, `list_findings`, `check_ip`, `update_finding_status` |
| 5 | Agent Skill for security findings reports |
| 6 | Production deployment (managed PostgreSQL, static files, secrets on the host) |
