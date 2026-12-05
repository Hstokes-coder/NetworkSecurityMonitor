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

### Step 1: Data models (commit `165d3a8`)

- `LogUpload` stores a SHA-256 fingerprint so duplicate imports are rejected. `NetworkEvent` has a database
  check on port ranges and indexes for the queries the rules run. `Finding` stores risk as an integer so it
  sorts by severity, and has a once-per-rule/source/upload constraint.
- **Added beyond the original plan:** `FindingStatusChange`, an audit trail written atomically by
  `Finding.set_status()`. Claude suggested it so that changes made in Phase 4 by the MCP agent
  (`actor='mcp-agent'`) are recorded alongside human changes. The admin site makes status read-only, so it
  cannot bypass the audit trail.
- Tests: 8 new (15 total).

### Step 2: CSV parser and synthetic data (commit `d5d4964`)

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

### Step 4: Authentication, roles, web upload and finding actions

**Request:** secure login and logout; authentication on every page; permission-based access to logs and
findings; a CSV upload form with validation and size limits; automatic parsing and detection; status
updates and confirm or false-positive actions; an audit trail with user, timestamp and explanation;
filtering and search; the existing design kept.

**Design decisions**

| Decision | Rationale |
|---|---|
| `LoginRequiredMiddleware` (Django 5.1+) instead of decorating each view | Secure by default: a new page cannot be accidentally left public. Only the login view is exempt. |
| **Three role groups** (Viewer, Analyst, Lead Analyst) defined in `monitor/roles.py` and synced by a `post_migrate` handler | One source of truth that stays reproducible on a fresh deployment database. A custom `confirm_attack` permission separates confirming an attack (Lead Analyst) from routine triage (Analyst). No role has delete permissions. |
| `permission_required(..., raise_exception=True)` on every view | A signed-in user without permission gets a clear 403 page instead of a confusing redirect back to login. |
| **Size limit enforced while the file streams in** (`SizeLimitedUploadHandler`, first in `FILE_UPLOAD_HANDLERS`) | Django's default handlers would write a large upload to a temporary file before any view code ran. The form and parser size checks remain as further layers. |
| An "authorized or synthetic data" confirmation checkbox on the upload form | Reinforces the project's data-handling rule at the point of upload. |
| **A required explanation** on every status and verdict change | Meets the audit-trail requirement (user, timestamp, explanation). Updates run under `select_for_update` inside a transaction, so two analysts cannot overwrite each other's change unnoticed. |
| Separate POST-only endpoints for status and verdict | Each is protected by its own permission and CSRF, and GET returns 405. |
| Raw events on a finding are gated by `view_networkevent` | "Restrict access to uploaded logs … based on user permissions" applies to the evidence as well. |
| Logout is POST-only; sessions expire at browser close or after 8 hours; `next=` redirects to other sites are ignored | Standard Django protections, each verified by a test. |
| Tests split from one 600-line `tests.py` into a `monitor/tests/` package | Split mechanically with Python's `ast` module, so existing tests moved without being retyped. The two page-test classes were rewritten to log in first. |

**Also added:** a date-range filter ("active from / to") on the findings page, an uploader column on the logs
page, the signed-in user and role with a logout button in the top bar, a sign-in page in the same dark
theme, and a 403 page.

**Testing: 100 tests, all passing on PostgreSQL** (38 new). New coverage:
- Anonymous GET redirects to login on every page, and anonymous POSTs change nothing.
- Login works with a valid password and is rejected with a bad one or an inactive account. An external
  `next=` redirect is ignored. Logout via GET returns 405; logout via POST ends the session. CSRF is
  enforced on finding updates, and the session cookie settings are checked.
- Roles: each group's permissions; a user with no role gets 403 everywhere; a Viewer can read but gets 403
  on upload, status and verdict; an Analyst cannot confirm; evidence is hidden without the event permission.
- Uploads through the web form: a valid upload records the uploader and creates 5 findings; a partial upload
  shows its rejected rows. Rejections covered: wrong extension, missing file, empty file, missing columns,
  binary content, missing confirmation checkbox, oversized file (stopped while streaming) and duplicate
  file. A `<script>` value in a CSV is rendered escaped.
- Finding updates: a status change creates an audit record with user, old and new status and explanation,
  shown on the page. Rejections covered: missing explanation, invalid status, unchanged status. A Lead
  Analyst can confirm and then withdraw confirmation, both audited. A false positive withdraws
  confirmation, and a false positive cannot be confirmed.

**Live server check: skipped at the developer's request.** Claude proposed an end-to-end check using
`curl` with two temporary users in the development database and cleanup that included a wildcard file
delete (`rm -f $SP/*.jar`). The developer rejected the command, and the live check was dropped in favor of
the 100 automated tests. Lesson recorded: avoid wildcard deletes and temporary accounts in the developer's
database; use exact paths, or let the developer drive manual checks.

**Known gaps:** no login rate limiting or lockout yet (must be addressed before public deployment). There is
no self-service password reset, because email is not configured; administrators manage accounts in `/admin/`.

---

## Phase 3: AbuseIPDB IP Reputation (2026-12-03)

### Step 1: Client and cache (commit `b0b30bf`)

`monitor/abuseipdb.py` and the `IPReputation` cache model.

- Before writing the client, Claude checked Python's `ipaddress.is_global` against our address ranges.
  It correctly excludes RFC 1918, RFC 5737 and IPv6 documentation addresses, but treats multicast
  (`224.0.0.1`) as global, so multicast is excluded explicitly.
- Rate limiting: a `429` response, or `X-RateLimit-Remaining: 0` on a successful response, pauses all
  lookups until `Retry-After` or `X-RateLimit-Reset`, capped at 24 hours. No requests are sent while paused.
- Errors become user-safe messages. The API key is never logged or included in any exception (both
  tested). A failed refresh falls back to the cached result, marked stale.
- **Bug caught by the tests:** the pause code used `django.utils.timezone.utc`, which was removed in
  Django 5. It would have crashed on the first real 429. Replaced with `datetime.timezone.utc`.
- 22 tests with mocked `requests.get` (122 total).

### Developer decision: manual-only lookups

Claude asked whether external source IPs should be checked automatically on upload or manually. The
developer chose **manual only**, to conserve quota and keep a human decision before an address is sent
to a third party. A test confirms that uploading logs makes no API calls.

### Steps 2–3: IP Reputation page and findings integration

| Feature | Details |
|---|---|
| New permission `check_ipreputation` | Lookups spend quota, so running one is separate from viewing. Analysts and Lead Analysts can run lookups; Viewers see cached results only. |
| IP Reputation page | Lookup form with an "ignore cached result" option; a result card with a score gauge, report counts, country, ISP, usage type, Tor and allowlist flags, and who checked it and when; a searchable, paginated list of cached lookups; banners for "not configured" and "rate-limited"; a link to findings involving the address. |
| Finding detail | A reputation panel for the source and destination IPs, with a Check or Refresh button that returns to the finding. Private and documentation addresses are labelled "not sent". Viewing a finding never triggers a lookup. |
| Findings list | A "Source reputation" column (score badge, "not checked", or "n/a" for private addresses), using one subquery rather than a query per row. |
| Safe redirects | The lookup endpoint accepts `next` only for same-site URLs. |

### Verifying the developer's API key

The developer added the key to `.env` themselves. Claude never saw it.

1. **Checked without displaying it:** the key is present, 80 hexadecimal characters (AbuseIPDB's format),
   with no stray quotes or spaces. `.env` is still mode 600 and git-ignored.
2. **One controlled live lookup** of `8.8.8.8` (Google Public DNS, a well-known public address chosen so
   no information about the developer's network was sent). It succeeded: score 0%, 243 reports from 59
   users, US, Google LLC, Content Delivery Network, allowlisted. The result was cached and no rate-limit
   pause was triggered.

**Bug found by the live check, not by the mocked tests:** a score of 0 had been labelled "No reports",
but 8.8.8.8 has 243 reports and scores 0 because AbuseIPDB suppresses scores for allowlisted addresses.
The level is now labelled "None", the card heading reads "Abuse confidence: None", and the card shows the
allowlist flag and report count. A regression test covers this case. Lesson: realistic test fixtures
should include edge cases from real API data, such as allowlisted addresses with many reports.

### Testing

**142 tests, all passing on PostgreSQL** (20 new in `test_ip_reputation_views.py`). They cover:
anonymous and no-role access; a Viewer seeing cached data but getting 403 when trying a lookup; GET
returning 405; a successful lookup storing who checked it; caching until a refresh is requested; private
and invalid addresses never being sent; HTML-escaped input; the "not configured" and rate-limit banners;
the API key never being rendered; list search; the score-0 label; safe and unsafe `next` redirects; the
finding panel for Analysts and Viewers; documentation addresses not being offered for lookup; the panel
hidden without permission; the findings-list reputation column; and uploads making no API calls.

**Known limitation:** the rate-limit pause is stored in each process's memory by default. With several
worker processes in production, a shared cache must be configured (Phase 6).

---

## Phase 4: MCP Server (2026-12-03)

### Proposal and developer decisions

Claude proposed five tools, the stdio transport, and a dedicated agent account before writing any code.
The developer chose:

- **Agent role: Analyst.** The agent can read everything, check IPs and change status, but cannot confirm attacks.
- **Allowed statuses: all four** (Open, Investigating, Resolved, False Positive), each audited and reversible.

### Checking the SDK before writing code

Claude inspected the installed `mcp` 2.3.0 package instead of relying on memory, which mattered:

- `mcp.server.fastmcp` no longer exists. In 2.x, `FastMCP` was renamed to **`MCPServer`**
  (`mcp.server.mcpserver`). Code written from v1 examples would not have imported.
- `@server.tool()` takes `ToolAnnotations` (read-only, destructive, idempotent, open-world hints) and builds
  structured output from return-type annotations.
- **Synchronous tools run in a worker thread** (`anyio.to_thread.run_sync`), so Django's ORM can be used
  without `SynchronousOnlyOperation` errors.
- `ToolError` is the documented way to send an expected error message to the model. Any other exception
  surfaces only as "Error executing tool", so internals don't leak.
- `mcp.Client(server)` connects in-process, which makes protocol-level tests possible without a subprocess.

### Design

| Component | Purpose |
|---|---|
| `monitor/mcp_tools.py` | Service layer. Plain functions that take the agent user, check the same model permissions as the web UI, and return pydantic models (typed, structured output). Easy to unit-test. |
| `monitor/mcp_server.py` | `build_server()` registers the five tools with descriptions, `Annotated[..., Field(...)]` constraints (enums, ranges, lengths) and annotations, and adds server instructions on handling untrusted text and the suspicious-vs-confirmed distinction. |
| `manage.py mcp_server` | Runs over stdio and redirects any stdout logging handler to stderr, because stdout carries the protocol. |
| `manage.py setup_mcp_agent` | Creates or resets the `mcp-agent` account: Analyst group, unusable password, never staff or superuser. Re-running it removes any privileges added by hand. |
| `.mcp.json` | Project registration for Claude Code. Contains a command only, no secrets. |

**Issue found during implementation:** tool calls run in pooled worker threads, and with
`CONN_MAX_AGE=60` each thread would have kept an idle PostgreSQL connection open between agent calls. That
would also stop the test runner from dropping its database. Each tool call now closes its thread's
connections when it finishes.

### Verification

1. **Tool listing over the protocol:** 5 tools, with read-only hints on the three read tools and an
   open-world hint on `check_ip_reputation`.
2. **Agent account in the development database:** `setup_mcp_agent` created `mcp-agent` with no usable
   password, not staff, in the Analyst group, with `change_finding` but not `confirm_attack`. This is the
   permanent account the developer approved, not a temporary test user.
3. **Stdio smoke test exactly as Claude Code launches it,** using read-only calls on the development
   database. The summary showed 386 events and 5 open findings. `get_alerts(min_risk=high, limit=3)`
   returned 3 of 4 with `truncated=true`. `get_finding` capped the events. A missing finding and a private
   IP returned clean error messages. No data was changed.
4. **Automated tests:** 24 new tests (**166 total, all passing on PostgreSQL**).
   - Service-layer tests (`TestCase`): account setup and resetting privileges; sorting, filters and
     truncation; finding detail; audit records as `mcp-agent`; all four statuses; a false positive
     withdrawing a human confirmation; rejections; a Viewer-role agent being read-only; a no-role account
     being denied; IP checks with caching and private-address refusal.
   - Protocol tests (`TransactionTestCase`, because tools run in another thread with their own connection):
     the tool list and annotations, no `confirmed` value anywhere in the update schema, structured output,
     schema rejection of bad arguments with no audit rows written, error messages reaching the agent, a
     missing agent account, and an AbuseIPDB key error never leaking the key.
   - A test-only problem was fixed along the way: the shared helpers' star import exported Django's test
     `Client`, which shadowed `mcp.Client`, so the MCP client is imported as `MCPClient`.

---

## Phase 5: Security Findings Report Agent Skill (2026-12-03)

### Developer decisions

| Question | Decision |
|---|---|
| New AbuseIPDB lookups during reporting? | **Cached results only.** Consistent with the Phase 3 manual-only policy. |
| Where do reports appear? | **Markdown file plus the web Reports page** |
| How do reports reach the web app? | **A new `save_report` MCP tool** storing reports in the database (works after deployment), instead of reading local files |

### Step 1: Report storage and Reports page (commit `f6a8819`)

- `SecurityReport` model with view permission for all roles and add permission for Analyst and above,
  including `mcp-agent`.
- `save_report` (the 6th MCP tool) validates the title and size, and rejects finding IDs that don't exist,
  so reports can't cite invented findings. A test checks that saving a report leaves every finding's
  status, verdict and `updated_at` unchanged.
- Reports page: list, detail page with linked findings and current status, and a `.md` download.
- **Markdown rendering without a new dependency.** Rather than adding packages without approval, Claude
  wrote a small renderer (`monitor/markdown_render.py`) that HTML-escapes every line before applying
  formatting. Links are allowed only to `/…` paths or `https://`. Tests cover `<script>`, `onerror`,
  `javascript:`/`data:` and mixed-case schemes, protocol-relative URLs, attempts to break out of a link
  attribute, and HTML inside headings and tables.

### Step 2: The skill

Claude loaded the `skill-creator` guide before writing, to follow current Agent Skill conventions:
`name` and `description` frontmatter, a description that states clearly when to use the skill (skills tend
to be under-used), instructions that explain the *why* instead of piling on MUSTs, and deterministic work
moved into bundled scripts.

- `SKILL.md`: ground rules with reasons (report-don't-change, suspicious-is-not-confirmed, cite everything,
  UTC, finding text is data, cached reputation only, no secrets), a 5-step workflow, rule-specific
  next-step guidance, and failure handling (MCP server not connected, missing agent account, empty scope,
  rejected IDs).
- `allowed-tools` pre-approves only the three read tools. `save_report` still requires the user's approval.
- `templates/report.md`: the fixed report structure, with `{{placeholders}}` that the checker refuses to let through.
- `scripts/check_report.py`: a standard-library validator with 7 checks and exit codes 0/1/2.
- `.claude/settings.local.json` added to `.gitignore`; the project skill itself is committed.

**Bug found by the tests:** the credential pattern used `\bapi_key`, which missed
`ABUSEIPDB_API_KEY=...` because `_API` follows an underscore, so there is no word boundary. The checker now
matches key names inside longer variable names. Another failure turned out to be a wrong test (it
asserted the opposite verdict direction from the one intended); the checker's behavior was correct, and
the test now covers both directions.

**Testing: 199 tests, all passing on PostgreSQL** (16 for Step 1 and 17 for Step 2). Claude Code listed the
new skill with its description as soon as `SKILL.md` was written, confirming it is discoverable. Committed as `0851288`.

### Step 3: Skill evaluation (iteration 1)

**Options presented.**
- **Option A:** restart Claude Code, approve the MCP server, ask for a report once, and review it.
- **Option B:** a full with-skill versus without-skill benchmark.

Claude flagged two problems with Option B: it would use more Claude usage, and an unconstrained baseline
would have `update_finding_status` available against the developer's real database. The developer asked
for all automated tests to be run, Step 2 committed, and three evaluations prepared and verified end to end.

**Constraint and how it was handled.** This session created `.mcp.json` part-way through, so it cannot load
the MCP tools, and subagents can't either. Claude therefore carried out each evaluation itself by following
`SKILL.md` step by step, with all data and saves going through the **real MCP server over stdio** (the same
`python manage.py mcp_server` launch Claude Code uses), driven by a small harness. The harness:

- launched the server with `ABUSEIPDB_API_KEY` **blanked**, so any AbuseIPDB request would have failed;
- logged every tool call;
- snapshotted findings, the audit trail, the reputation cache and reports before and after.

**Test cases** (`.claude/skills/security-findings-report/evals/`, in the `claude plugin eval` layout:
`prompt.md`, `case.yaml`, one grader file per check):

| Case | Prompt (abridged) | Scope used |
|---|---|---|
| `full-open-findings-report` | "Generate a security findings report for all open findings … and publish it" | `status=active` → 5 findings |
| `critical-high-for-instructor` | "my instructor wants a short write-up of just the critical and high risk alerts from dec 1 2026" | `min_risk=high, since=2026-12-01` → 4 |
| `single-ip-report` | "write up everything we have on 203.0.113.45 … for the SOC lead" | `ip=203.0.113.45, status=all` → 1 |

**Results: 21/21 checks passed (7 per case),** graded programmatically from saved evidence
(`docs/skill-evaluation/iteration-1/*/with_skill/grading.json`):

| Requirement | Evidence |
|---|---|
| Accurate reports through MCP | Tool calls per case: summary ×1, alerts ×1, finding ×N, save ×1, with 0 errors. Every detailed finding's risk, event count, first and last seen, source IP and verdict cross-checked against the raw MCP data: all match. Scope filters returned exactly 5, 4 and 1 findings, and the Medium Telnet finding was correctly excluded from the Critical/High report. |
| Checker | All three PASS on the first run. **Negative controls** (an overclaim, a timestamp without a time zone, a missing finding) were each caught, so a PASS is meaningful. |
| Saved to PostgreSQL | Reports 1, 2 and 3 stored, with Markdown identical to the files, the correct findings linked, and author `mcp-agent`. |
| Displayed on the Reports page | The list shows all three titles. Detail pages return HTTP 200, render the headings, tables and one section per finding, and contain no raw `<script>`. The `.md` download works. Pages were rendered by calling the views directly as `mcp-agent`, so no session or user was created in the development database. |
| No findings modified | Findings snapshot (status, verdict, `updated_at`, `resolved_at`) identical before and after; audit entries 0 → 0; `update_finding_status` never called. |
| No new AbuseIPDB requests | `check_ip_reputation` never called; reputation cache identical (1 entry, unchanged); key blanked in the server process. Every in-scope IP is a lab or documentation address, reported as "n/a (private or lab address)". |

The skill-creator viewer was generated as `docs/skill-evaluation/iteration-1/review.html` and opened for the
developer, with Outputs and Benchmark tabs.

**Issue found by the evaluation (not yet fixed):** finding #7's stored description reads "Port(s): 22
(service)" instead of "22 (SSH)". The detection rule only names ports from the sensitive-port list, and SSH
isn't on it. The reports worked around this by stating "port 22 (SSH)". A one-line fix to the port-name
lookup in `detection.py` is proposed for the developer to approve.

**Limitations of this evaluation, stated plainly.**
- The runs were not independent: the same model wrote the skill, executed it and graded it. Programmatic
  grading reduces, but does not remove, that bias.
- No without-skill baseline was run, so the comparative benefit of the skill is not measured.
- The acceptance test that remains is Option A: one request in a fresh Claude Code session that loads the
  MCP server, with the developer reviewing the result.

---

## Phase 6: Production Security and Deployment (2026-12-04)

### Housekeeping before Phase 6
- **Evaluation files committed** (`ecb1764`) after auditing all 55 files. There were no real secrets, emails or local
  paths. All network data is lab or documentation addresses. The only other IPs are `127.0.0.1`, a multicast example,
  and `8.8.8.8` (public DNS, from the Phase 3 key check). The one "credential" hit was the README placeholder `<long-random>`.
- **SSH label fix** (`3abb4a9`): a display-only `SERVICE_NAMES` table, so port 22 reads "SSH" and unlisted ports read
  "unknown service". Thresholds and the sensitive-port list are unchanged, which a test verifies.

### Plan and decisions (`60c1a38`, `docs/deployment-plan.md`)

The requirements review found 9 of 11 done. Git commits are only partly done (local only), and public deployment is
missing. It also found deployment blockers: unstyled pages with `DEBUG=False`, no WSGI server, no login limiting,
a per-process cache, and no professor access. A search of free hosting found Render's free Postgres expires after 30
days and PythonAnywhere's free tier is MySQL-only, so Render + Neon was proposed as the fallback.

The developer chose:
- **course/FHSU infrastructure** (details pending);
- **all five packages approved**;
- a **public GitHub repository**;
- **MCP local-only**;
- their **GitHub noreply email** for public commits. Claude explained where to find it (Settings → Emails → "Keep my
  email addresses private") and will change nothing until the developer supplies it.

### Step 1: Host-independent hardening

**Checked the installed packages before configuring them:**
- **django-axes 9.1** no longer uses `django-ipware`; without a callable it uses `REMOTE_ADDR`. Behind a proxy, every
  user would then share the proxy's IP and lockout. Claude wrote `monitor/client_ip.py`, which trusts
  `X-Forwarded-For` only for a configured number of proxy hops (default 0), taking the Nth address from the right so
  forged left-hand entries are ignored.
- **Django 6.1 has built-in CSP** (`django.middleware.csp`, `SECURE_CSP`), so no extra package was needed.

| Item | Change |
|---|---|
| Login limiting | `django-axes`: username + IP locked on the 5th failure for 30 minutes, reset on success, themed `locked_out.html` (HTTP 429), axes backend first and middleware last |
| Shared cache | `DatabaseCache` in PostgreSQL (`createcachetable`), so the AbuseIPDB pause is shared by all workers |
| Static files | WhiteNoise + `CompressedManifestStaticFilesStorage` when not DEBUG |
| Upload and request limits | `DATA_UPLOAD_MAX_MEMORY_SIZE` 1 MB; `gunicorn.conf.py` (header limits, 60 s timeout, `forwarded_allow_ips` = localhost); `deploy/nginx.conf.example` (`client_max_body_size 6m`, overwrite `X-Forwarded-For`) |
| HTTPS and cookies | Added `__Secure-` cookie names in production; existing SSL redirect, HSTS and proxy header kept |
| CSP | `default-src 'none'`, `'self'` for scripts, styles, images and fonts, `frame-ancestors 'none'`, no `unsafe-inline`. The **one** inline style in the app (the reputation gauge width) became an SVG `width` attribute, so the strict policy works. |
| Database | `DATABASE_URL` via `dj-database-url`, rejects non-PostgreSQL URLs; `CONN_HEALTH_CHECKS` on |
| Dependencies | `requirements.txt` (42 runtime pins) and `requirements-dev.txt` (`pip-audit`); `.python-version` 3.14 |

**Problems found and fixed during Step 1:**
- Claude first wrote a confusing `AXES_FAILURE_LIMIT` line that hid a forward reference to `env_int`, and replaced
  it with a direct `int(os.environ.get(...))`.
- An existing test used the test client's `login()`, which django-axes rejects because there is no request to take
  an IP from. The test now signs in through the real login form.
- Two new tests had wrong expectations. Axes locks *on* the 5th failure, so that attempt itself returns 429. And the
  CSP enum's string form needed `str()`. The behavior was correct in both cases.
- Before a public push, GitHub push protection could flag the checker test's fake `sk-ant-…` key and private-key
  header, so those strings are now assembled at runtime. They remain in earlier commits.

### Verification

| Check | Result |
|---|---|
| Test suite on PostgreSQL | **219/219 passing**, 17 new in `test_production.py` |
| `pip-audit -r requirements.txt` and the whole environment | **No known vulnerabilities** |
| Production rehearsal (`DEBUG=False`, `DATABASE_URL` to local PostgreSQL) | `collectstatic`: 131 files, hashed and gzip. `check --deploy`: only the deliberate W021 (HSTS preload). `migrate --check`: clean. |
| Gunicorn in production mode (anonymous GETs only, no accounts) | Login page 200 with hashed CSS; strict CSP, `X-Frame-Options: DENY`, `nosniff`, `same-origin` referrer and COOP headers; `__Secure-csrftoken` Secure and HttpOnly; CSS `Cache-Control: immutable`; anonymous dashboard redirects to login; 404 with no traceback; no errors in the Gunicorn log |
| MCP after adding axes | 0 bytes of stray stdout; stdio still lists 6 tools; read-only call works. MCP stays local-only. |
| **Full Git history scan** (13 commits, 185 file versions) | No real secrets; no `django-insecure` key; no emails or local paths in contents. Every pattern hit is a placeholder, environment lookup, fake test value or CIDR base. **Only personal data:** the FHSU email in commit author and committer metadata, to be replaced with the GitHub noreply address before any push. |

### GitHub noreply email and history rewrite (2026-12-04)

The repository will be **public**, and every commit recorded the developer's university email as author and committer.
The developer chose their GitHub noreply address. Claude explained where to find it (Settings → Emails → "Keep my
email addresses private") and showed every command for approval before running any of them.

1. **Backup:** `git bundle create ~/network_security_monitor-pre-email-rewrite.bundle --all`, stored outside the
   repository. Verified OK, 210 KB.
2. **Project-only identity:** `git config --local user.email <noreply address>`. The global setting for the
   developer's other repositories was left unchanged.
3. **Rewrite:** `git filter-branch --env-filter` changed only author and committer emails that matched the old
   address. `git-filter-repo` wasn't installed, and the built-in tool avoided installing software.
4. **Verification:**
   - 14 → 14 commits, **every commit's file tree hash identical** (content byte-for-byte unchanged) and identical
     subjects;
   - all 219 tests pass;
   - the old email appeared 0 times on `main`. It still appeared via `--all`, which turned out to be `refs/original/`,
     filter-branch's own backup references.
5. **Cleanup:** deleted `refs/original`, expired the reflog and ran `gc --prune=now`. Afterwards the old email appears
   **0 times in all reachable history**, with 0 unreachable old commits left. The external bundle is the only copy of
   the old history.

All commit IDs changed, so references in this log and the deployment plan were updated (9 references; none of the old
IDs remain in tracked files). This was safe because nothing had been pushed.

| Old ID | New ID | Commit |
|---|---|---|
| `8931c3e` | `0d5263d` | Phase 1: Project foundation with secure settings, PostgreSQL, and dashboard |
| `aa63bd5` | `165d3a8` | Phase 2 Step 1: data models for uploads, events, findings, and audit trail |
| `8f5fba2` | `d5d4964` | Phase 2 Step 2: CSV log parser and synthetic lab data |
| `b9446a7` | `5827054` | Phase 2 Step 3: detection rules, verdicts, and findings UI |
| `72cbfc1` | `a5a3aac` | Phase 2 Step 4: authentication, roles, web upload, and finding actions |
| `b52ee46` | `b0b30bf` | Phase 3 Step 1: AbuseIPDB client with caching and rate-limit handling |
| `c381113` | `b9d4d5e` | Phase 3 Steps 2-3: IP Reputation page and findings integration |
| `7a61e57` | `9126d45` | Phase 4: MCP server for AI-agent triage of security findings |
| `8a16ada` | `f6a8819` | Phase 5 Step 1: report storage, save_report MCP tool, and Reports page |
| `67bae1b` | `0851288` | Phase 5 Step 2: security-findings-report Agent Skill |
| `b1b0786` | `ecb1764` | Phase 5 Step 3: skill evaluation (iteration 1) and documentation |
| `eb78ec4` | `3abb4a9` | Fix brute-force description label: port 22 is SSH, not "service" |
| `37a6877` | `60c1a38` | Phase 6: production security and deployment plan with requirements review |
| `7032f0e` | `1874fef` | Phase 6 Step 1: production hardening and dependency checks |

### Option A: live acceptance test of the Agent Skill (2026-12-04)

**Setup.** The developer restarted Claude Code (`/restart`, which also updated it from 2.1.332 to 2.1.336). The new
session loaded `.mcp.json` and made the `network-security-monitor` tools available, closing the gap left by the
iteration-1 evaluation, where the session that created `.mcp.json` could not load them.

**Procedure** (evidence in `docs/acceptance-test/`):
1. **Before snapshot** of findings, audit trail, reputation cache and reports: 5 findings, 0 audit entries,
   1 cached IP, 3 reports.
2. **Loaded only the four tools the skill uses** (`get_security_summary`, `get_alerts`, `get_finding`, `save_report`).
   `update_finding_status` and `check_ip_reputation` were never loaded into the session.
3. **Invoked the skill** through the Skill tool. Claude Code served it from `.claude/skills/security-findings-report/`.
4. **Gathered data** with 7 read-only calls: summary, `get_alerts(status="active", limit=100)` (5 matching, not
   truncated), and `get_finding` for #7, #10, #8, #6, #9. Byte totals were recomputed from the events: #10 =
   765,665,702 and #8 = 79,437.
5. **Wrote the report** from the template to `reports/security-findings-2026-12-04-acceptance.md`. A suffix was
   added because today's file name was already used by the earlier evaluation.
6. **Checker:** `PASS` on the first run.
7. **`save_report`** returned report 4 at `/reports/4/` with 5 findings and 8,819 characters.
8. **After snapshot and comparison:** findings unchanged, 0 new audit entries, reputation cache unchanged, exactly
   one new report.
9. **Reports page verification** (views called directly as `mcp-agent`, so no session or user was created):
   - the list returns 200 and includes report 4;
   - the detail page returns 200 with the title, 5 finding sections, 2 tables, "Findings covered (5)" and 0 raw
     `<script>` tags;
   - the `.md` download returns 200;
   - the stored Markdown is identical to the local file.

**Result: PASS on every requirement.** Report summary: 5 open findings (Critical 1, High 3, Medium 1), 0 confirmed.
Top recommendation: review SSH authentication logs on 10.10.0.5, which was targeted by both #7 and #6.

**Observation:** finding #7's stored description still reads "22 (service)", because it predates the SSH label fix
(`3abb4a9`) and detection never rewrites existing findings. The report states "port 22 (SSH)" from the evidence.
A small note on the checker: in zsh the pipeline exit status is `pipestatus` (lowercase), so the `exit=` echo printed
blank. The `PASS` line is the authoritative result.

**Final automated tests:** **219/219 passing on PostgreSQL**:

| Module | Tests |
|---|---|
| settings | 4 |
| models | 11 |
| parsers | 11 |
| detection | 31 |
| views | 10 |
| auth | 36 |
| abuseipdb | 22 |
| ip_reputation_views | 20 |
| mcp | 24 |
| reports | 16 |
| report_skill | 17 |
| production | 17 |

`check` is clean, there are no missing migrations, and `check --deploy` shows only the deliberate W021.

### Account requests with administrator approval (2026-12-04)

**Request:** let people request an account from the login page, with a Create Account page in the dashboard design.
New accounts need administrator approval, and administrators assign the Viewer or Analyst role. Prevent privilege
escalation, rate-limit registration, validate passwords, and preserve existing behavior. Show the changes before
committing or pushing.

**Review of the existing system:** accounts were created only by administrators. Login used django-axes lockout,
authorization came from three role groups, and passwords had Django's four validators with an 8-character minimum.
There was no self-registration, approval workflow or registration rate limit.

**Design** (the developer approved the requirements; Claude chose the mechanisms):
- An `AccountRequest` model, one per self-registered user, records the status, reason, requester IP, reviewer,
  time, assigned role and note. A custom `approve_accountrequest` permission is held by **no role group**, so only
  superusers can review by default.
- `monitor/accounts.py` is the **single code path** for create, approve and reject. Requested users are created
  inactive and never staff or superuser. Approval allows only Viewer or Analyst, clears staff, superuser and
  individual permissions, and sets the groups to exactly the chosen role. Only pending requests can be decided, with
  row locks.
- `AccountRequestForm`:
  - extends Django's `UserCreationForm`, so password validation includes similarity to the username, name and email;
  - blocks reserved usernames, including `mcp-agent`, so nobody can register the MCP agent's account name;
  - enforces case-insensitive uniqueness of usernames and emails;
  - requires an authorized-use checkbox;
  - includes a CSS-hidden honeypot field (no inline style, so the strict CSP still holds).
- `PendingAwareAuthenticationForm` tells an applicant who enters the right password that the request is pending or
  rejected. Wrong passwords still get the generic message.
- Rate limiting (`monitor/ratelimit.py`) runs on the PostgreSQL cache, so it is shared across workers: 10
  attempts per IP per hour (counted before validation), 3 requests per IP per day, and a site-wide cap of 100 pending.
- The password minimum is raised to 12 characters for all new passwords; existing passwords are unaffected until changed.
- UI: the Create Account, Request received and Too many requests pages in the login-card style; an Account Requests
  page with status tabs, inline approve and reject forms, and a pending badge in the navigation. Django admin is
  read-only for requests, so approvals can't bypass the role rules.

**Bug found by the tests:** Django 6.1's `BaseUserCreationForm.clean_username` records an error for a username that
differs only in case and **returns `None`** rather than raising. Calling `.lower()` on that result caused a 500 error
for "Existing" against "existing". Claude read Django's source to confirm, then fixed it by returning early when the
parent has already rejected the username.

**Testing:** 28 new tests in `test_accounts.py`, and the CSP inline-content test now also covers the registration
pages. **247/247 passing on PostgreSQL.** `check` and `makemigrations --check` are clean, and `check --deploy` shows
only W021. All 219 existing tests passed unchanged before the new tests were added, so existing behavior is preserved.

**Independent verification by the developer:** the developer ran the full suite from their own macOS Terminal, outside
Claude Code: **247 tests passed in 30.684 seconds on PostgreSQL**, matching Claude's run (247 passed, about 30.4 s).

### Repository security settings and final deployment checklist (2026-12-04)

**GitHub protections.** The developer asked for Dependabot alerts and verification of all repository protections.
Claude enabled the alerts, then reported each remaining setting rather than changing it silently. The developer chose
to enable all four optional protections, applied with `gh api`:

| Protection | State | How |
|---|---|---|
| Dependabot alerts | ✅ enabled, 0 open | `PUT /repos/…/vulnerability-alerts` |
| Dependabot security updates (fix pull requests) | ✅ enabled | `PUT /repos/…/automated-security-fixes` |
| Secret scanning and push protection | ✅ enabled (GitHub default for public repositories), 0 alerts | — |
| Private vulnerability reporting | ✅ enabled | `PUT /repos/…/private-vulnerability-reporting` |
| CodeQL code scanning (default setup) | ✅ configured; first analysis started | `PATCH /repos/…/code-scanning/default-setup` |
| Ruleset "Protect main" | ✅ active: blocks deletion and force-push (`non_fast_forward`) of the default branch | `POST /repos/…/rulesets` |

Generic-pattern secret scanning and secret validity checks were left off; the developer didn't ask for them.

**History backup kept private,** as the developer asked: `~/network_security_monitor-pre-email-rewrite.bundle` was
changed from mode 644 to **600** (owner-only). It stays outside the repository, `*.bundle` is git-ignored, there are 0
bundles on GitHub, and the bundle still verifies.

**Requirements review and final checklist** (`docs/deployment-checklist.md`): 10 of 11 requirements are met.
**Only public deployment remains**, blocked solely on the hosting decision. No new features are needed; professor
access uses the existing account request flow (request, then approval as Viewer), so no password is shared. The
checklist covers pre-deployment status, the hosting decision, production variables, database steps (including
`createcachetable`, and *not* running `setup_mcp_agent` in production), the application server, a post-deployment
smoke test, professor access, documentation, rollback and after-launch tasks. Open questions for the developer: course
rubric or submission items, and FHSU hosting details.

### CodeQL alert review and fixes (2026-12-04)

The first CodeQL scan (CodeQL 2.27.6, commit `54e4002`) reported 4 alerts. Claude traced each one before acting.

**#3 and #4: `py/url-redirection` (medium), `monitor/views.py:286` and `:308`.** After an AbuseIPDB lookup,
`ip_lookup` redirected to a client-supplied `next` URL. It was validated with Django's `url_has_allowed_host_and_scheme`
(same host, HTTPS when secure), and a test already showed `https://evil.example.com/` was refused, so it was **not
exploitable**. CodeQL doesn't model that check, though. **Fix (developer-approved): remove the user-supplied URL
entirely.**
- The finding page's lookup form now sends `return_finding=<id>`.
- `_return_finding_url()` accepts only ASCII digits for an existing finding, and builds the target with
  `reverse('monitor:finding_detail', args=[pk])`.
- Otherwise the redirect goes to the fixed IP Reputation page, with the normalized IP passed through `urlencode`.
- `url_has_allowed_host_and_scheme` and the `next` parameter are gone from the app code.
- **Regression tests (7):**
  - the finding ID redirects to the server-built URL;
  - the default redirect is the fixed page;
  - `next` is ignored for external, protocol-relative, backslash, `javascript:` and same-site paths;
  - invalid `return_finding` values fall back to the fixed page (`999999`, `0`, `-1`, `abc`, `1.5`, an Arabic-Indic
    digit, URLs, paths, a leading space, empty);
  - the `Location` header is always a site-relative path;
  - an invalid IP still returns to the finding page;
  - the finding page form sends the ID and no `next`.

The alerts are left open so CodeQL can mark them fixed on its next scan, rather than being dismissed by hand.
**Confirmed:** after the fix was pushed (`212a9ce`), the automatic CodeQL run ("Push on main", CodeQL 2.27.6) completed
successfully, and GitHub marked **#3 and #4 as fixed** at 2026-12-04 11:23 UTC. The new analysis has 2 results, down from
4. Both are the #1/#2 false-positive flow, now at `check_report.py:159` and `:163`, and they stay dismissed.
**Open CodeQL alerts: 0.**

**#1 and #2: `py/clear-text-logging-sensitive-data` (high),
`.claude/skills/security-findings-report/scripts/check_report.py:157` and `:161`.**

*Verification:* Claude downloaded the analysis SARIF and read the data flow:
`SECRET_PATTERNS` (line 50) → `label` (line 135) → f-string (line 137) → `problems` → `print` (lines 157 and 161).
The source is flagged only because of its **name**. `label` is always one of four fixed description strings written in
the source (for example `'private key block'`). The matched text is never stored or printed: `pattern.search(text)`
is used only as a boolean. **Verdict: false positive** for the flagged flow.

*Additional finding, not flagged by CodeQL:* while reviewing the rest of the file, Claude found that the template
placeholder check echoed up to 40 characters of report text from inside `{{…}}`. A credential pasted into a
placeholder would have been partly printed; running the same input through the `54e4002` checker confirmed it printed
`{{ token=ffff…`. **Fixed:** the message now gives the line number only. After the fix, checker output contains only
fixed labels, finding IDs, fixed-vocabulary words matched by the overclaim pattern, timestamps and line numbers, never
arbitrary report text.

*Regression test:* `test_checker_output_never_contains_secret_text` puts an 80-character hex key, a `password:`
assignment, an `sk-ant-…` string and a key inside a placeholder into a report, then asserts that none of them (nor a
20-character fragment) appears in the output. It fails against the old checker and passes against the new one.

*Dismissed on GitHub* as "false positive", under the developer's account and with the developer's approval, each with
a justification comment (256 and 247 characters, within GitHub's 280 limit) pointing to this entry.

**Results:** 254/254 tests passing on PostgreSQL (7 new). `check` and `makemigrations --check` are clean,
`check --deploy` shows only W021, `pip-audit` is clean, and the checker still passes `docs/acceptance-test/report.md`.
Shown to the developer first, then committed and pushed with approval as `212a9ce`.

### Deployment preparation for Render + Neon (2026-12-04)

The developer approved **Render (web) + Neon (PostgreSQL)** free tiers. Claude re-checked the terms on the providers'
**own** documentation, through a page-reading subagent:
- Render Free: no Shell or one-off jobs; spins down after 15 min; 750 h/month; temporary filesystem; SMTP blocked;
  Python 3.14.10 by default.
- Render Postgres Free is deleted 30 + 14 days after creation, which confirmed the choice of Neon.
- Neon Free: 1 GB, 100 CU-hours/month, scales to zero, no inactivity deletion documented. Use the **direct** endpoint
  for migrations and dumps and the **pooled** endpoint (PgBouncer, transaction mode) for the app.
- Neither provider states whether a card is required. The developer will stop if asked for payment details.
- **Render does not document `X-Forwarded-For` or `X-Forwarded-Proto` behavior**, so Claude did not guess
  `DJANGO_TRUSTED_PROXY_COUNT`. It stays `0` (safe: the header is ignored) until the chain is measured from the live
  access log.

**Changes:**
- `DB_DISABLE_SERVER_SIDE_CURSORS`, which Django needs behind a transaction-mode pooler.
- The Gunicorn access log records the `X-Forwarded-For` chain, to measure the proxy count. Verified with a local
  Gunicorn run.
- `*.dump` added to `.gitignore`.
- The runbook `docs/deployment-render-neon.md`, plus updates to the checklist, README and `.env.example`.

**Least privilege on Neon:** roles created in the Neon Console receive `neon_superuser`, so the app role `nsm_app` is
created with SQL. It can read and write rows only (no DDL); migrations use the owner role from the developer's Mac.

**Protecting the local database (developer requirement):** the first draft of the runbook used
`source .env.neon-admin`. If that file had been missing or wrong, `createsuperuser` and `import_logs` would have run
silently against the **local** database. Claude replaced this with `deploy/neon_admin.py`, which refuses to run unless
the admin file is mode 600 and the URL is PostgreSQL on a **direct** `*.neon.tech` host with `sslmode=require`. It
prints only a masked target and never the password. 5 tests cover local, loopback, non-Neon and look-alike
(`neon.tech.evil.example.com`) hosts, the pooled endpoint, missing `sslmode`, file permissions, and the CLI never
printing the password.

**Security review before committing:**
- Only placeholders and fake test URLs are present.
- The `X-Forwarded-For` value is client-controlled but cannot inject log lines (no newlines in HTTP headers), and it is
  only logged, never trusted.
- `GUNICORN_FORWARDED_ALLOW_IPS='*'` is recommended only for Render, whose Free services cannot receive private-network
  traffic and are reached only through its load balancer. It affects HTTPS-scheme detection only, not client-IP
  security decisions.

### Production deployment on Render + Neon (2026-12-04 to 2026-12-05)

**Live:** https://network-security-monitor-6dim.onrender.com. The developer approved and performed every account
creation, secret entry and deploy. Claude worked through `deploy/neon_admin.py` (masked output) and anonymous HTTPS
requests, and never displayed a credential.

**Database (Neon):**
- **Connection verified:** encrypted (SSL), PostgreSQL 18.7; empty before migrating.
- **Schema:** 35 migrations, 24 tables, cache table, 3 role groups, applied through the guard. A before-and-after
  snapshot of the **local** database proved it untouched.
  - *Mistake noted:* Claude's first local snapshot command had a quoting error, so the comparison it printed was
    meaningless. Claude reported this and re-verified with a script.
- **App role `nsm_app`,** created through the guard and verified as `nsm_app` through the pooler: row-level access only;
  `CREATE`, `DROP`, `ALTER` and `TRUNCATE` denied; not a superuser, and not in `neon_superuser`.
  - The first attempt sent a SCRAM verifier so the plaintext password would never leave the Mac. Neon refused ("Neon
    only supports being given plaintext passwords"). The transaction rolled back cleanly (no role, no grants, no
    file), and the password was then sent over TLS, the same as Neon's own Console.
- **Pooled connection checked through Django** before deploying, with server-side cursors disabled. *Mistake noted:*
  one check printed a cursor object that revealed the pooled hostname and role name (no password). Claude reported it
  and printed only counts afterwards.

**Render:**
- **Pre-deploy rehearsal** of the exact build and start commands from a fresh GitHub clone: build passed (131 static
  files); Gunicorn bound to `$PORT` with 2 workers.
- **Health check path:** Render doesn't document the `Host` header its checker uses. A simulation showed production
  Django answers internal or `localhost` hosts with **400**, so the path was left empty (TCP probe) to avoid failing
  healthy deploys.
- **Hostname collision:** the "expected" `network-security-monitor.onrender.com` served an unrelated third-party site
  ("NetSentinel"). Read-only investigation found zero matches in the code and history, our routes returning 404,
  none of our security headers, and no related repository. **Root cause:** Render subdomains are global, so the service
  was assigned `…-6dim.onrender.com`. The developer updated `ALLOWED_HOSTS` and `CSRF_TRUSTED_ORIGINS`. Claude warned
  the developer not to interact with the third-party site.

**Anonymous smoke tests: 19/19.** HTTPS redirect, HSTS, strict CSP, `DENY`, `nosniff`, referrer and COOP headers,
`__Secure-` cookies, hashed static files, login required everywhere (including `/admin/`), Create Account page, and a
404 without debug details. Database writes through the live app were confirmed with a failed-login lockout
(429 on the 5th), whose test records were then removed.

**Trusted proxy count (the hardest part).**
1. **Finding:** Render delivers every request from `127.0.0.1`, so with count `0` all visitors shared one IP. That made
   lockouts per-username and registration limits site-wide.
2. **First value, `2`,** was based on the developer's reading of one log line. The live check showed rotating Cloudflare
   addresses and **no lockout**, which is *worse* than `0`. Claude had the value reverted immediately.
3. **Exact chain:** two new log lines showed `"<client>, <Cloudflare edge>, <Render 10.x>"`, so the correct value is
   **`3`**.
4. **`3` didn't take effect** across two redeploys (live tests still recorded loopback). Claude ruled out the code
   (top-level read, a per-request callable, and a local Gunicorn reproduction with the real chain), the header (a
   probe with one forged address showed the 4-entry chain arriving intact), and a typo (a 40-address positional probe
   showed the live count was `0`).
5. **Temporary startup diagnostic** (developer-approved, `76e3eb0`): logs only variable **names** (via `repr`) and the
   effective count, with tests proving no secret values are logged. The deploy that loaded it showed both workers
   with **3**. Live verification then passed: one stable public visitor IP outside Cloudflare's and Render's ranges,
   single and multiple forged values ignored, lockout on the 5th failure, and the positional probe confirming 3.
6. **Diagnostic removed** (`e69d7d8`, code identical to `42119e1`) and redeployed; the checks passed again.

**Lesson recorded in the runbook:** after any Render environment change, verify live behavior; the dashboard value and a
"Live" status are not proof. The live checks are scripted there.

**HSTS** was raised from 3600 to **31536000** after HTTPS was verified, and confirmed live. Preload stays off.

**Production functional tests,** performed by the developer and each verified by Claude in PostgreSQL:

| Test | Result on screen | Database verification |
|---|---|---|
| T1 CSV upload | Partial upload: 2 of 7 imported, 5 rejected; duplicate rejected | Uploads 1→2, events 384→386, findings 5; new upload `partial`, uploaded by `h_stokes`, 5 line-numbered errors stored; still one copy of the sample file |
| T2 Status update | Open → Investigating; audit trail correct | Exactly 1 status change, by `h_stokes` (no MCP actor), with the explanation verbatim; verdict still suspected; 40/40 events kept; other findings untouched |
| T3 IP reputation | 10.10.0.5 refused; 8.8.8.8: 0%, 242 reports from 57 sources, allowlisted; second check cached | Exactly 1 cache row (8.8.8.8, checked by `h_stokes`); its timestamp proves the cache hit made no second API call; no row for 10.10.0.5 |
| T4 Reports | 0 reports; search works; `/reports/1/` returns 404 with no debug output | 0 reports. Anonymous report URLs return 302 to login. *Note:* Claude's first anonymous check followed the redirect and reported 200 (the login page); re-checked without following redirects. |
| T5 Account approval | Request, then "awaiting approval", then approved as Viewer; Account Requests hidden; upload blocked with 403; test account deactivated | 1 request, approved as Viewer by `h_stokes` with the note; user has exactly the Viewer group, is not staff or superuser, has 0 direct permissions, and is inactive |

**Backups:** baseline and final `pg_dump` taken with credentials only in `PG*` environment variables, saved to
`backups/` (mode 700/600, git-ignored). The **restore test** of the final dump into a temporary local database first
failed: Neon dumps include 161 non-standard `SET (pg_attver=…)` column options that standard PostgreSQL rejects. With
only those lines filtered out, it restored with no errors and every table count matched production. The temporary
database was dropped and the local database was confirmed unchanged. The procedure is documented in the runbook.

**Final state:** 260 tests passing. Production holds synthetic data only. The professor's access path is account
request, then Viewer approval. All 11 course requirements are met (see `deployment-checklist.md`).

### Review against the professor's feedback (2026-12-05)

The developer asked for the project to be checked against six specific feedback points, without unnecessary changes to
the application. Documentation only; no application code changed.

| # | Feedback point | Finding | Change |
|---|---|---|---|
| 1 | CSV format, parser, validation, port-scan detection, failed-login limitation | The CSV format and rules were documented, but not *why* CSV, the parser pipeline, or more than one line on the failed-login limitation | README: "Selected upload format: CSV" with rationale; the three-stage parser (file checks, row validation, atomic import with detection); port-scan sliding-window detail; a new section, "Why firewall logs cannot detect failed logins" |
| 2 | AbuseIPDB limits, 24-hour PostgreSQL cache, manual lookups, environment key | Mostly covered. **One outdated statement:** the README still said the rate-limit pause lived in per-process memory, although Phase 6 had moved it to the PostgreSQL cache. | AbuseIPDB limits **verified on AbuseIPDB's own pricing page and API docs** (1,000 check+report requests per day on the free plan, HTTP 429, rate-limit headers, `maxAgeInDays` 1–365; reset time not published); the 24 h PostgreSQL cache stated explicitly; environment-only key handling; the outdated note replaced |
| 3 | Synthetic or authorized data only | Stated, but the exact production contents weren't listed | The README lists the production data exactly: two generated sample files, address ranges, no captured traffic, and the single 8.8.8.8 key-verification lookup |
| 4 | MCP vs. Skill separation | **Not explained anywhere** | New README section with a responsibility table and the reasons for separating them, linked to the evaluation and acceptance evidence |
| 5 | Hermes Lab reflection | Claude read the developer's public `hermeslabHosiaStokes` repository (6 commits, 2026-11-26: three automations, a custom skill, redacted transcripts). **It contains no reflection on MCP vs. Skills** ("MCP" and "reflection" appear 0 times). | The README says so plainly and claims no such reflection. It cites only what the lab documents: an unreliable skill-only run (wrong or invented results, actions claimed without tool calls) and the developer's conclusion that the program should do the calculations. These are described as lessons the design applies. It also notes that the lab's proposal to use Hermes for monitoring was not adopted. |
| 6 | README covers everything without credentials or personal data | Scanned (see below) | — |

**An unverifiable claim was caught before publishing:** the first draft said production uses a *separate* AbuseIPDB key
from development. That has not been verified (the production key exists only in Render), so it was reworded as a
recommendation.

---

## Roadmap

| Phase | Scope |
|---|---|
| 2 | ✅ Models, CSV parsing, detection rules, findings UI, authentication and roles, web upload, status and verdict actions |
| 3 | ✅ AbuseIPDB client with caching and rate-limit handling, IP reputation page, findings integration |
| 4 | ✅ MCP server: `get_security_summary`, `get_alerts`, `get_finding`, `check_ip_reputation`, `update_finding_status` |
| 5 | ✅ Agent Skill `security-findings-report`, `save_report` MCP tool, Reports page |
| 6 | ✅ Production deployment: Render + Neon, hardened, verified (https://network-security-monitor-6dim.onrender.com) |
