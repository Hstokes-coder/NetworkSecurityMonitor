# Network Security Monitor

A Django web application for analyzing authorized lab network logs, checking IP reputation with
AbuseIPDB, and tracking security findings by risk level and status. It includes an MCP server, so
an AI agent can triage alerts, and a reusable Agent Skill that generates security findings reports.

> **Graduate final project — INF601 Advanced Programming with Python, Fort Hays State University.**
> Only sample or authorized lab network data is used. No production or third-party traffic is analyzed.

**Repository:** https://github.com/Hstokes-coder/NetworkSecurityMonitor · **Live site:** https://network-security-monitor-6dim.onrender.com (Render Free + Neon Free; the first request after 15 idle minutes takes about a minute while the instance wakes)

**License:** none. This is a course project; the code is public to view, but all rights are reserved.

## Contents

- [Features](#features) · [Tech Stack](#tech-stack) · [Project Structure](#project-structure) · [Local Setup](#local-setup)
- [Environment Variables](#environment-variables) · [Roles and Permissions](#roles-and-permissions) · [Account Requests](#account-requests) · [CSV Log Format](#csv-log-format)
- [Detection Logic](#detection-logic) · [IP Reputation (AbuseIPDB)](#ip-reputation-abuseipdb)
- [MCP Server](#mcp-server-ai-agent-integration) · [Agent Skill](#agent-skill-security-findings-reports) · [MCP Server vs. Agent Skill](#mcp-server-vs-agent-skill)
- [Production Configuration](#production-configuration) · [Security Notes](#security-notes) · [Testing](#testing)
- [AI-Assisted Development](#ai-assisted-development)

## Features

| Feature | Status |
|---|---|
| Django project, secure settings, PostgreSQL configuration | ✅ Phase 1 |
| Security monitoring dashboard with navigation | ✅ Phase 1 (layout), Phase 2 (live data) |
| CSV network log parsing with row-level validation (`import_logs` command) | ✅ Phase 2 |
| Rule-based detection: port scan, brute force, sensitive ports, large transfers | ✅ Phase 2 |
| Security findings with risk levels, suspicious/confirmed verdicts, and an audit trail | ✅ Phase 2 |
| Findings list (search, risk/status/verdict/rule/date filters, pagination) and detail page with evidence | ✅ Phase 2 |
| Login and logout; every page requires authentication | ✅ Phase 2 Step 4 |
| Role-based access: Viewer, Analyst, Lead Analyst | ✅ Phase 2 Step 4 |
| Self-service account requests with administrator approval (Viewer or Analyst) | ✅ Post-Phase 6 |
| Web CSV upload with validation and a size limit enforced while streaming | ✅ Phase 2 Step 4 |
| Status and verdict updates in the UI with a required explanation (audit trail) | ✅ Phase 2 Step 4 |
| AbuseIPDB IP reputation: cached manual lookups, rate-limit handling, reputation on findings | ✅ Phase 3 |
| MCP server (retrieve alerts, review findings, check IPs, update finding status) | ✅ Phase 4 |
| Agent Skill `security-findings-report`, `save_report` MCP tool, and Reports page | ✅ Phase 5 |
| Production hardening: login lockout, shared cache, WhiteNoise, CSP, secure cookies, `DATABASE_URL`, Gunicorn | ✅ Phase 6 Step 1 |
| Public deployment: https://network-security-monitor-6dim.onrender.com (Render + Neon, see `docs/deployment-render-neon.md`) | ✅ Phase 6 |

## Tech Stack

- Python 3.14, Django 6.1
- PostgreSQL 18 (via `psycopg` 3)
- `python-dotenv` for environment-based configuration
- `requests` (AbuseIPDB), `mcp` (Model Context Protocol server)

## Project Structure

```
NetworkSecurityMonitor/
├── config/               # Django project settings, URLs, WSGI/ASGI
├── monitor/              # Main app
│   ├── models.py         # LogUpload, NetworkEvent, Finding, FindingStatusChange
│   ├── parsers.py        # CSV validation and import
│   ├── detection.py      # Detection rules
│   ├── roles.py          # Role groups and their permissions
│   ├── forms.py          # Upload, status, and verdict forms
│   ├── uploads.py        # Upload handler enforcing the size limit while streaming
│   ├── client_ip.py      # Proxy-aware client IP for login lockouts
│   ├── accounts.py       # Account request creation and approval rules
│   ├── ratelimit.py      # Registration rate limiting on the shared cache
│   ├── markdown_render.py  # Safe (HTML-escaped) Markdown rendering for reports
│   ├── abuseipdb.py      # AbuseIPDB client: caching, rate limits, error handling
│   ├── mcp_server.py     # MCP server (stdio) and tool definitions
│   ├── mcp_tools.py      # MCP service layer: permission checks, queries, typed outputs
│   ├── tests/            # Test suite, one module per area
│   └── management/commands/  # import_logs, run_detection, mcp_server, setup_mcp_agent
├── templates/            # base.html layout, registration/login.html, 403.html, monitor/ pages
├── static/css/main.css   # Dashboard theme
├── sample_data/          # Synthetic lab CSV logs and the seeded generator script
├── docs/
│   ├── claude-development-log.md   # How Claude Code was used, phase by phase
│   ├── deployment-plan.md          # Production security and deployment plan
│   ├── skill-evaluation/           # Agent Skill evaluation (iteration 1)
│   └── acceptance-test/            # Live acceptance test evidence (Option A)
├── .env.example          # Template for environment variables (no secrets)
├── requirements.txt      # Runtime dependencies (pinned)
├── requirements-dev.txt  # Dev/CI tools (pip-audit)
├── gunicorn.conf.py      # Production WSGI server settings
├── deploy/nginx.conf.example  # Reverse proxy template (HTTPS, 6 MB body limit)
├── .mcp.json             # Registers the MCP server with Claude Code (no secrets)
├── .claude/skills/security-findings-report/   # Agent Skill (SKILL.md, template, checker, evals)
└── manage.py
```

## Local Setup

1. **Clone and create a virtual environment** (Python 3.14, see `.python-version`)
   ```bash
   git clone https://github.com/Hstokes-coder/NetworkSecurityMonitor.git
   cd NetworkSecurityMonitor
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Create the PostgreSQL role and database.** Run these as the PostgreSQL superuser in a regular
   Terminal window, for example `/Library/PostgreSQL/18/bin/psql -U postgres -h localhost` on macOS
   with the EDB installer. psql needs an interactive prompt to ask for the password.
   ```sql
   CREATE ROLE nsm_user WITH LOGIN CREATEDB PASSWORD 'choose-a-strong-password';
   CREATE DATABASE network_security_monitor OWNER nsm_user ENCODING 'UTF8';
   REVOKE ALL ON DATABASE network_security_monitor FROM PUBLIC;
   ```
   `CREATEDB` is only needed locally, so Django's test runner can create its test database.

3. **Configure environment variables**
   ```bash
   cp .env.example .env
   python -c "from django.core.management.utils import get_random_secret_key as k; print(k())"
   ```
   Paste the generated key into `DJANGO_SECRET_KEY`, set `DB_PASSWORD`, and set `DJANGO_DEBUG=True`
   for local development.

4. **Migrate, create the cache table, and run**
   ```bash
   python manage.py migrate
   python manage.py createcachetable   # shared cache used for the AbuseIPDB rate-limit pause
   python manage.py runserver
   ```
   Open http://127.0.0.1:8000/.

5. **Create an administrator account.** Run this in a regular Terminal window, because it prompts
   for a password:
   ```bash
   python manage.py createsuperuser
   ```
   Sign in at http://127.0.0.1:8000/accounts/login/. To add other users, use the admin site
   (`/admin/`) and add each one to a role group (see [Roles and Permissions](#roles-and-permissions)).

6. **Load the synthetic lab data** (optional). Upload `sample_data/lab_network_logs.csv` on the
   **Network Logs → Upload CSV** page, or from the command line:
   ```bash
   python manage.py import_logs sample_data/lab_network_logs.csv sample_data/lab_network_logs_with_errors.csv
   ```

## Environment Variables

| Variable | Purpose | Default |
|---|---|---|
| `DJANGO_DEBUG` | Enable debug mode. Never enable in production. | `False` |
| `DJANGO_SECRET_KEY` | Django cryptographic signing key. **Required** when DEBUG is off. | — |
| `DJANGO_ALLOWED_HOSTS` | Comma-separated hostnames | `localhost,127.0.0.1` in debug |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | Comma-separated `https://` origins for deployment | empty |
| `DB_ENGINE` | `postgresql`, or `sqlite` for offline testing only | `postgresql` |
| `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`, `DB_PORT`, `DB_SSLMODE` | PostgreSQL connection | see `.env.example` |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key. Without it, cached results still display but new lookups are disabled. | empty |
| `ABUSEIPDB_MAX_AGE_DAYS` | Report lookback window sent to the API (clamped to 1–365) | `90` |
| `ABUSEIPDB_CACHE_HOURS` | How long a cached lookup is treated as fresh | `24` |

## Roles and Permissions

Every page requires login, enforced by Django's `LoginRequiredMiddleware`, so new pages are protected
by default. Each page also checks a model permission. Groups are created automatically after
`migrate` from `monitor/roles.py`.

| Role | Dashboard, logs, findings, evidence, cached IP reputation | Upload logs | Change status (incl. False Positive) | Run AbuseIPDB lookups | Confirm attack |
|---|:-:|:-:|:-:|:-:|:-:|
| **Viewer** | ✅ | — | — | — | — |
| **Analyst** | ✅ | ✅ | ✅ | ✅ | — |
| **Lead Analyst** | ✅ | ✅ | ✅ | ✅ | ✅ |

- A signed-in user with no role gets a 403 page asking them to request access. No role can delete records.
- Raw network events on a finding are shown only with the `view_networkevent` permission.
- Every status or verdict change requires a written explanation. It is stored in the audit trail with
  the user and a timestamp, and shown on the finding's page.
- Logout is POST-only, protected by CSRF. Sessions expire when the browser closes or after 8 hours.
- Login redirects only to pages on this site (`next=` values pointing to other domains are ignored).

## Account Requests

People can ask for access from the login page (**Request an account** → `/accounts/register/`). Requests must be approved
by an administrator before the account can sign in.

**For applicants:** the form asks for a username, email, optional name, password (twice), an optional reason, and
confirmation of authorized use. After submitting, signing in shows "awaiting administrator approval" until a decision is
made, or "not approved" if the request was rejected. Both messages appear only if the correct password is entered;
anyone else sees the normal invalid-login message.

**For administrators:** the **Account Requests** page (with a pending-count badge in the navigation) lists pending
requests, oldest first, with tabs for approved and rejected ones. **Approve** activates the account with exactly one role,
**Viewer** or **Analyst**. **Reject** requires a reason. Every decision records the reviewer, time, role and note.
By default only superusers can review requests: the `monitor.approve_accountrequest` permission belongs to no role group.
In Django admin, account requests are read-only.

**Security controls**

| Threat | Control |
|---|---|
| Self-granted privileges | The form has no role, staff or permission fields, and any extra POST fields are ignored. New users are created **inactive**, not staff or superuser, with no groups or permissions. |
| Escalation at approval | The role is checked on the server against Viewer and Analyst only (Lead Analyst and admin rights are never granted here). Approval also clears staff, superuser and individual permissions and sets the groups to exactly the chosen role. |
| Tampering with other accounts | Only users that came through a request can be decided, and only while pending. Decided requests can't be changed. Admin-created accounts have no request. |
| Impersonation | Reserved usernames (`admin`, `root`, `mcp-agent` and others) are blocked. Usernames and emails are unique regardless of case. |
| Weak passwords | Django validators: **minimum 12 characters** (raised from 8, applies to every new password), not common, not entirely numeric, not similar to the username, name or email |
| Automated sign-ups | Per client IP on the shared cache: 10 attempts per hour (including invalid ones) and 3 new requests per day, plus a site-wide cap of 100 pending requests. Limits return HTTP 429. A hidden honeypot field silently discards bots. |
| CSRF and login brute force | CSRF on every form; login lockout (django-axes) still applies |

Settings: `REGISTRATION_MAX_ATTEMPTS_PER_HOUR`, `REGISTRATION_MAX_ACCOUNTS_PER_DAY`, `REGISTRATION_MAX_PENDING`.

## CSV Log Format

**Selected upload format: CSV.** The monitor ingests firewall connection logs as comma-separated values. CSV was chosen
because firewalls, SIEMs and spreadsheet tools can all export it; Python's standard `csv` module parses it with no extra
dependency; every row can be validated field by field; and the synthetic lab data can be generated and reviewed as plain
text. Other formats (syslog, JSON, PCAP) are not accepted.

**How the parser works** (`monitor/parsers.py`):
1. **File-level checks before reading any row:** `.csv` extension; size limit enforced while the upload streams in and
   again on the bytes read; UTF-8 encoding (an Excel byte-order mark is tolerated); no binary content; required columns
   present (header names are case-insensitive and in any order); and a SHA-256 fingerprint, so the same file can't be
   imported twice even if renamed.
2. **Row-level validation:** each field is checked against the rules below. An invalid row is skipped and reported with
   its line number (for example `Line 4: invalid timestamp "yesterday"`); valid rows are still imported. Up to 50 errors
   are stored, together with the true rejected count.
3. **Atomic import:** valid rows are bulk-inserted in one database transaction together with the upload record, and the
   **detection rules run in the same transaction**. An import therefore never ends up half-done or with events but no
   findings.

| Column | Required | Rules |
|---|---|---|
| `timestamp` | yes | ISO 8601, e.g. `2026-12-01T14:03:22Z`. Naive times are treated as UTC. |
| `src_ip`, `dst_ip` | yes | Valid IPv4 or IPv6 address |
| `dst_port` | yes | Integer from 0 to 65535 |
| `protocol` | yes | `TCP`, `UDP`, `ICMP`, `OTHER` (case-insensitive) |
| `action` | yes | `ALLOW`/`DENY`/`DROP`, plus aliases `ACCEPT`, `PERMIT`, `PASS`, `REJECT`, `BLOCK` |
| `src_port` | no | Integer from 0 to 65535, or blank |
| `bytes_sent` | no | Non-negative integer, or blank (treated as 0) |

Files must be UTF-8 `.csv` files of 5 MB or less (`MAX_LOG_UPLOAD_SIZE`). Invalid rows are skipped and reported with
their line number; valid rows are still imported. Re-importing an identical file is rejected.

The upload form also requires the uploader to confirm that the file comes from an authorized lab
environment or contains synthetic data. The size limit is enforced by a custom upload handler while the
request streams in: an oversized file is discarded instead of being written to a temporary file. In
production, also set a body-size limit on the reverse proxy.

## Detection Logic

Detection runs automatically after each import, over that upload's events. Thresholds are in
`settings.DETECTION`; the numeric ones can be overridden with environment variables such as
`DETECTION_PORT_SCAN_MIN_PORTS=30`.

| Rule | Fires when (default thresholds) | Risk |
|---|---|---|
| **Port scan** | One source reaches **≥ 20 distinct ports** on one target within **5 minutes** | High |
| **Potential brute force** (repeated denied) | **≥ 20 denied or dropped** attempts from one source to the **same target and port** within **10 minutes** | Critical for SSH (22) or RDP (3389), otherwise High |
| **Sensitive port access** | An **allowed** connection to Telnet 23, SMB 445, RDP 3389, MS SQL 1433, MySQL 3306 or PostgreSQL 5432 | High if the source is external, Medium if it is internal (RFC 1918) |
| **Large data transfer** | One source sends **≥ 500 MB** to one destination within **60 minutes** (allowed traffic only) | High |

How it works:

- **Sliding time windows.** Events are grouped (for example by source and target) and a time window
  slides over them in time order. Only events inside a window that crosses the threshold are linked
  to the finding, so background traffic from the same IP is not included.
- **One finding per rule, per source IP, per upload.** This is enforced by a database constraint.
  Re-running detection (`python manage.py run_detection`) creates no duplicates and never overwrites
  an analyst's status changes.
- **Evidence.** Each finding stores its linked events, the event count, and first-seen and last-seen timestamps.
- **The brute-force rule groups by target port**, so a port scan, which touches each port once, does not
  also trigger it.

**Port-scan detection in detail.** Events are grouped by (source IP, target IP) and sorted by time. A 5-minute window
slides over each group while a running count of **distinct destination ports** is kept, adding ports as events enter the
window and removing them as they leave. When a window reaches **20 or more distinct ports**, the events inside it become
the finding's evidence. The finding records the peak port count, how many attempts were denied or dropped, and its first
and last seen times. In the synthetic data, 198.51.100.66 probes 40 ports on 10.10.0.5 in under two minutes and is
reported as a *possible* port scan (High, Suspicious).

### Why firewall logs cannot detect failed logins

A firewall log records **connections**: who connected to which IP and port, with what protocol, whether the firewall
allowed or denied it, and how many bytes were sent. It does **not** record what happened inside an allowed connection.
As a result:
- **A failed login is invisible.** If the firewall *allows* an SSH or RDP connection and the password is wrong, the log
  shows an ordinary allowed connection. Authentication failures are recorded by the service itself (for example
  `/var/log/auth.log` for SSH, or the Windows Security event log for RDP), not by the firewall.
- **"Repeated denied connections" is not the same as "failed logins".** The brute-force rule counts attempts the
  **firewall blocked**, so it is reported as a *potential* brute-force attempt. Those attempts never reached a login
  prompt.
- **A successful login after guessing is also invisible.** The log can't show whether an attacker eventually got in,
  which is why every brute-force finding recommends checking the target's authentication logs.
- Detecting real failed and successful logins would require ingesting authentication logs, which is outside this
  project's CSV firewall-log scope.

### Suspicious activity vs. confirmed attacks

Every automated finding has the verdict **Suspicious activity**. Its title uses hedged wording
("Possible", "Potential", "Unusually") and its description says it needs analyst review. Only an explicit,
audited action (`Finding.set_verdict('confirmed')`) can mark a finding as a **Confirmed attack**.
Marking a finding as a false positive withdraws any confirmation. Status (Open, Investigating, Resolved,
False Positive) tracks the workflow; the verdict tracks what the activity actually was.

### Known limitations

- **Per-upload scope.** Activity split across two uploaded files is not correlated.
- **Fixed thresholds, no baseline.** The rules do not learn normal behavior per host, so a busy legitimate
  host (for example a backup server) can trigger the large-transfer rule. A slow scan below the rate
  threshold (fewer than 20 ports in 5 minutes) is missed.
- **Vertical scans only.** One port probed across many hosts (a horizontal scan) is not detected yet.
- **Firewall logs show connections, not outcomes.** The brute-force rule cannot see login attempts or
  whether any attempt succeeded, so it reports *potential* brute force.
- **The sensitive-port rule has no allowlist,** so authorized administration (for example RDP from an
  admin jump host) is flagged Medium and has to be closed as expected activity.
- **Internal vs. external** is decided only by RFC 1918 ranges (configurable with `INTERNAL_NETWORKS`).

## IP Reputation (AbuseIPDB)

The **IP Reputation** page and each finding's page show AbuseIPDB data for public IP addresses.

- **API limits** (AbuseIPDB's pricing page and API documentation, checked 2026-12-05): the free plan allows
  **1,000 check and report requests per day** (the pricing page gives one combined figure). Exceeding it returns
  **HTTP 429**, and responses carry `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` (an epoch
  timestamp) and `Retry-After`. AbuseIPDB does not publish the reset time of day. `maxAgeInDays` must be between 1 and
  365; this project sends `ABUSEIPDB_MAX_AGE_DAYS` (default 90, clamped to that range).
- **Lookups are manual only.** An Analyst or Lead Analyst clicks **Check reputation**. Uploading logs and
  viewing findings never call the API. This conserves the daily quota and avoids sending addresses to a third party
  without a decision.
- **Only public unicast addresses are sent.** Private (RFC 1918), loopback, link-local, documentation
  (RFC 5737 / 3849), reserved and multicast addresses are refused before any request. They are labelled
  "not sent to AbuseIPDB". All of the synthetic sample data falls in these ranges.
- **Caching (24 hours, in PostgreSQL).** Results are stored in the `IPReputation` table in PostgreSQL and reused for
  `ABUSEIPDB_CACHE_HOURS` (default **24**) before a new lookup is made.
  "Ignore cached result" or "Refresh reputation" forces a new lookup. Viewers can see cached results.
- **Rate limits.** On HTTP 429, or when a response reports `X-RateLimit-Remaining: 0`, all lookups pause
  until `Retry-After` or `X-RateLimit-Reset` (capped at 24 hours). A banner shows when lookups resume,
  and cached results remain available.
- **Failures.** Timeouts (5 s connect, 10 s read), a rejected key, invalid addresses, 5xx errors and
  malformed responses produce user-safe messages. If an older cached result exists, it is shown and
  labelled stale.
- **Interpretation.** The 0–100 *abuse confidence* score is grouped as None (0), Low (1–24), Medium (25–74)
  or High (75–100). The page states that scores are community-report context, not proof of malicious
  activity. A score of 0 does not mean "no reports": AbuseIPDB suppresses the score for allowlisted
  addresses (8.8.8.8 scores 0 with more than 240 reports), so the report count and allowlist flag are
  shown alongside the score.
- **Credential handling.** The API key is read only from the `ABUSEIPDB_API_KEY` environment variable (`.env`
  locally, which is git-ignored; Render's environment settings in production). It is sent only in the `Key` request
  header and never logged, displayed, stored or committed; tests check that it never appears in log messages, errors or
  pages. Production's key is set only in Render's environment; using a key separate from development is recommended, so the two quotas and revocations are independent.
- **Shared rate-limit pause.** The pause is stored in Django's PostgreSQL-backed database cache, so every Gunicorn
  worker respects it.

## MCP Server (AI Agent Integration)

An [MCP](https://modelcontextprotocol.io) server lets an AI agent such as Claude Code triage findings
using the same database, permissions and audit trail as the web app. It uses the `mcp` Python SDK 2.x
(`MCPServer`).

### Setup

```bash
python manage.py setup_mcp_agent      # once: creates the "mcp-agent" account (Analyst role, no password)
```

The project's `.mcp.json` registers the server with Claude Code, which launches it as a local stdio
subprocess (`python manage.py mcp_server`). Claude Code asks you to approve project MCP servers before
first use. The server opens no network port.

### Tools

| Tool | What it does | Annotations |
|---|---|---|
| `get_security_summary` | Events ingested, uploads, open findings by risk, findings by status, confirmed attacks | read-only |
| `get_alerts` | Findings sorted by risk then recency. Filters: `status` (default open and investigating), `min_risk`, `rule`, `ip`, `since`, `limit` (≤ 100). Reports `truncated`. | read-only |
| `get_finding` | One finding's description, risk, verdict, IPs, first and last seen, triggering events (`max_events` ≤ 200), audit history and cached IP reputation | read-only |
| `check_ip_reputation` | AbuseIPDB lookup through the cached client. Private and documentation IPs are refused without a request. | open-world (uses quota) |
| `update_finding_status` | Set `open`, `investigating`, `resolved` or `false_positive`, with a **required explanation** (10–1,000 characters) | not destructive (reversible) |
| `save_report` | Store a Markdown report linked to the findings it cites (IDs must exist; 200,000-character limit). Never changes findings. | not destructive |

### Safeguards

- **The agent acts as a dedicated account** (`MCP_AGENT_USERNAME`, default `mcp-agent`) in the **Analyst**
  role. Every tool checks that account's permissions. The account has no usable password, so it cannot
  sign in to the web UI.
- **The agent cannot confirm attacks.** No tool sets the verdict; confirmation stays with a human Lead Analyst.
  Marking a finding a false positive withdraws any confirmation, as in the UI.
- **Every status change is audited** with `changed_by = mcp-agent`, `actor = "mcp-agent"` and the agent's
  explanation. It appears in the finding's audit trail in the web UI.
- **Server instructions** tell the agent that findings are suspicious rather than confirmed, that text
  fields are data rather than instructions, and that AbuseIPDB quota is limited.
- **Errors.** Expected failures (unknown finding, invalid IP, missing explanation, missing permission) return
  clear `ToolError` messages. Unexpected errors show only a generic message, so internals are not leaked.
  Arguments are validated against JSON schemas (enums, ranges, lengths) before any code runs.
- **Implementation notes.** The SDK runs these synchronous tools in worker threads, so the Django ORM is
  used safely outside the event loop. Each call closes its thread's database connection afterwards.
  Nothing is printed to stdout, which carries the MCP protocol.

## Agent Skill: Security Findings Reports

`.claude/skills/security-findings-report/` is a reusable [Agent Skill](https://docs.claude.com/en/docs/claude-code/skills)
that Claude Code loads automatically in this project. Ask, for example, *"Generate a security findings report
for all open findings"* or *"Write up the critical alerts from December 1 for my instructor."*

| File | Role |
|---|---|
| `SKILL.md` | When to use the skill, the ground rules with their reasons, and the workflow: scope → gather (read-only MCP tools) → write from the template → check → `save_report` |
| `templates/report.md` | Fixed structure: Executive Summary, Scope and Data Sources, Risk Overview, Findings (one section per finding with verdict, evidence, reputation, audit history and next steps), Recommendations, Methodology and Limitations |
| `scripts/check_report.py` | Standard-library validator. Run with `--finding-ids` and `--confirmed-ids`. Exits 0 (PASS) or 1 (FAIL with a list of problems). |

**Safeguards built into the skill**

- **Read-only toward findings.** The frontmatter pre-approves only `get_security_summary`, `get_alerts` and
  `get_finding`. The instructions forbid `update_finding_status`. `save_report` (which still asks for your
  approval) creates a report record only.
- **Suspicious vs. confirmed.** Unconfirmed findings must be worded as suspicious or potential. The checker
  rejects a verdict line that doesn't match the finding's real verdict, and phrases such as "confirmed
  attack", "was compromised" or "has been exfiltrated" in unconfirmed sections, unless they are hedged
  ("does not show whether…").
- **Evidence discipline.** Every in-scope finding must be cited as `#id`. `save_report` rejects unknown IDs.
  Timestamps must carry a UTC marker. Template placeholders and credential-like strings fail the check.
- **Cached IP reputation only.** No new AbuseIPDB lookups during reporting. Uncached public IPs are listed as
  "not checked", with a recommendation for a manual lookup.
- Reports are saved locally to the git-ignored `reports/` folder and published to the **Reports** page
  (login and the `view_securityreport` permission required). The page renders Markdown with all HTML escaped.

### Skill evaluation (iteration 1)

Three test cases live in `.claude/skills/security-findings-report/evals/`, in the layout `claude plugin eval`
reads. Results are in `docs/skill-evaluation/iteration-1/`: reports, MCP tool-call logs, database snapshots,
`grading.json`, `benchmark.md`, and a `review.html` viewer.

| Test case | Scope | Checks passed |
|---|---|---|
| `full-open-findings-report` | All 5 open findings | 7/7 |
| `critical-high-for-instructor` | Critical and High findings since 2026-12-01 (4) | 7/7 |
| `single-ip-report` | Findings involving 203.0.113.45 (1) | 7/7 |

Verified for every run:

- Data came through the **real MCP server over stdio**: `get_security_summary`, `get_alerts`, `get_finding`, then `save_report`.
- The reports were **accurate**: each finding's risk, event count, first and last seen and source IP match the MCP data.
- All three **passed `check_report.py`**. Negative controls showed the checker catches an overclaim, a missing time zone and a missing finding.
- Each report was **saved to PostgreSQL** with the stored Markdown identical to the file and the correct findings linked.
- Each report **renders on the Reports page**, with a working download.
- **No finding was modified.** Findings and audit-trail snapshots were identical before and after, and `update_finding_status` was never called.
- **No new AbuseIPDB requests.** `check_ip_reputation` was never called, the server ran with the API key blanked, and the reputation cache was unchanged.

**Caveat:** the session that created `.mcp.json` cannot load its tools, so these runs were carried out by
Claude following `SKILL.md` step by step over the MCP protocol, not by an independent Claude Code session.
No without-skill baseline was run, because it would have had `update_finding_status` available against the
real database. The live acceptance test below closes the first gap.

### Live acceptance test (Option A): PASS

In a fresh Claude Code session (after `/restart`), Claude Code connected the `network-security-monitor` MCP server
from `.mcp.json`, loaded the `security-findings-report` skill, and produced a report on all open findings.
Evidence is in [`docs/acceptance-test/`](docs/acceptance-test/README.md).

| Check | Result |
|---|---|
| MCP server connected; skill loaded from `.claude/skills/` | ✅ |
| Data gathered with 7 read-only MCP calls (summary, alerts, 5 × finding) | ✅ |
| `check_report.py` | ✅ PASS on the first run |
| Saved via `save_report` → **report 4** in PostgreSQL; stored Markdown identical to the file; 5 findings linked | ✅ |
| Reports list and `/reports/4/` render (HTTP 200, 5 finding sections, no raw `<script>`); `.md` download works | ✅ |
| No findings modified (snapshots identical, 0 audit entries before and after) | ✅ |
| No AbuseIPDB requests (`check_ip_reputation` never loaded or called; cache unchanged) | ✅ |

## MCP Server vs. Agent Skill

The two are deliberately separate, with different jobs:

| | MCP server (`monitor/mcp_server.py`, `monitor/mcp_tools.py`) | Agent Skill (`.claude/skills/security-findings-report/`) |
|---|---|---|
| **What it is** | Code: a set of typed **tools** that give an AI agent controlled access to the application | Instructions: a reusable **procedure** (`SKILL.md`), a report template and a checker script |
| **Answers** | *What can the agent do, with which data?* | *How should a findings report be produced?* |
| **Contains** | Database queries, permission checks, input validation, AbuseIPDB calls, audited status changes, report storage | Scope rules, writing rules (suspicious vs. confirmed, cite IDs, UTC), the report structure, `check_report.py` |
| **Enforces** | Rules that hold **no matter what the agent is told**: the `mcp-agent` account is an Analyst, can't confirm attacks, must explain status changes, and private IPs are never sent | Report quality: required sections, accurate verdicts, no overclaiming, no secrets. Pre-approves only the three read-only tools. |
| **Reusable by** | Any MCP client and any prompt (triage, questions, reports) | Any request for a findings report, in any project that connects this MCP server |
| **Runs** | Locally over stdio; never connected to production | Inside Claude Code, calling the MCP tools |

**Why separate them:**
- **Facts come from code, not from the model.** Counts, timestamps, IPs and reputation scores are computed by the
  application and returned by tools, so a report can only cite real data. `save_report` rejects finding IDs that don't
  exist, and the checker rejects reports that overstate a verdict.
- **Security doesn't depend on the agent following instructions.** Even if a skill were wrong or ignored, the MCP layer
  would still refuse to confirm attacks, still audit every change, and still never send private IPs to AbuseIPDB.
- **Each can change independently.** The report procedure can be improved without touching database code, and the tools
  serve other tasks as well as reports.

**Evidence that it works:** a 21/21-check evaluation and a live acceptance test in a fresh Claude Code session
(`docs/acceptance-test/`). The skill used only read-only tools plus `save_report`, findings were unchanged, and no
AbuseIPDB request was made.

### Relationship to the Hermes Lab

An earlier course lab, the Hermes Lab (public repository
[`Hstokes-coder/hermeslabHosiaStokes`](https://github.com/Hstokes-coder/hermeslabHosiaStokes), committed 2026-11-26),
built a custom `security-log-analyzer` skill and recorded three automation runs with redacted transcripts. That lab does
**not** include a reflection comparing MCP servers with skills, and this project does not claim one. Its documented
results do, however, bear directly on the design above:
- The lab's skill was loaded, but the agent produced wrong, incomplete or invented results, and several times reported
  actions **without calling any tool**. The final numbers had to be entered and verified manually.
- The lab concluded that *the program should do the calculations, so results don't depend on an agent's own math*, and
  described skills as *turning repeatable checks into reusable instructions*.

This project applies those lessons. Data access and every calculation live in tested application code behind MCP tools.
The skill only describes the procedure. A deterministic checker, tool-call logs and database snapshots verify the
output instead of trusting the agent's claims. The Hermes Lab's proposal to use Hermes for ongoing monitoring was not
adopted; the final project uses Claude Code with a local MCP server.

## Production Configuration

Run in production with `DJANGO_DEBUG=False` and `gunicorn -c gunicorn.conf.py config.wsgi` behind a reverse proxy
(see `deploy/nginx.conf.example`). The full plan, including requirements review and hosting, is in
[`docs/deployment-plan.md`](docs/deployment-plan.md). The step-by-step go-live checklist is [`docs/deployment-checklist.md`](docs/deployment-checklist.md).

| Control | Implementation |
|---|---|
| Login attempt limiting | `django-axes`: a username + client-IP pair is locked on the 5th failure for 30 minutes (`AXES_FAILURE_LIMIT`, `AXES_COOLOFF_MINUTES`). Successful login resets the counter. Attempts are stored in PostgreSQL without passwords. Lockout page in the app theme. |
| Client IP behind proxies | `monitor/client_ip.py` trusts `X-Forwarded-For` only for `DJANGO_TRUSTED_PROXY_COUNT` hops (default 0), so clients cannot spoof their IP to dodge lockouts |
| Shared cache | Django database cache in PostgreSQL (`manage.py createcachetable`), so the AbuseIPDB rate-limit pause is shared by all Gunicorn workers |
| Static files | WhiteNoise with hashed, compressed files (`collectstatic`) and long-lived cache headers |
| Upload limits | App: streaming `SizeLimitedUploadHandler` (5 MB), `DATA_UPLOAD_MAX_MEMORY_SIZE` 1 MB. Gunicorn: request line, header and timeout limits. nginx: `client_max_body_size 6m`. |
| HTTPS and cookies | SSL redirect, HSTS, `__Secure-` prefixed Secure and HttpOnly session and CSRF cookies, `SECURE_PROXY_SSL_HEADER` |
| Content Security Policy | Django 6.1's built-in CSP: `default-src 'none'`, scripts, styles and images from `'self'` only, no `unsafe-inline`, `frame-ancestors 'none'`. Enforced in production, report-only in DEBUG. The app has no inline styles or scripts; the reputation gauge is an SVG. |
| Database | `DATABASE_URL` (PostgreSQL only, `sslmode=require` recommended) with connection health checks; a least-privilege app role |
| Dependencies | Pinned runtime `requirements.txt`; `pip-audit` (dev only) reports no known vulnerabilities |
| MCP | Local stdio only; never connected to the production database |

### Production deployment (verified 2026-12-05)

Live at **https://network-security-monitor-6dim.onrender.com**: Render Free (web, Ohio) and Neon Free (PostgreSQL 18.7, US East). Full runbook:
[`docs/deployment-render-neon.md`](docs/deployment-render-neon.md); checklist:
[`docs/deployment-checklist.md`](docs/deployment-checklist.md).

| Area | Verified on the live site |
|---|---|
| Transport and headers | HTTP → HTTPS redirect, HSTS one year, strict CSP (no `unsafe-inline`), `X-Frame-Options: DENY`, `nosniff`, same-origin referrer and COOP, `__Secure-` Secure and HttpOnly cookies |
| Access control | Every app page and `/admin/` require login; 404 pages show no debug details |
| Client IP and lockout | `DJANGO_TRUSTED_PROXY_COUNT=3` gives one stable public visitor IP; single and multiple forged `X-Forwarded-For` values ignored; lockout on the 5th failure |
| Database | The app runs as `nsm_app` (row-level privileges only) over Neon's pooled, encrypted connection; schema changes run from the developer's Mac through `deploy/neon_admin.py` |
| Functional tests | T1 partial and duplicate CSV upload · T2 status change with audit trail · T3 AbuseIPDB live lookup, private-IP refusal and cache hit · T4 Reports empty state and 404 · T5 account request → Viewer approval → 403 on upload |
| Data | Synthetic lab data only; the MCP server stays local and never connects to production |
| Backup | Private, git-ignored `pg_dump`; restore-tested |

**Demonstration data: synthetic only.** Production contains exactly what was loaded for the demonstration:
- `sample_data/lab_network_logs.csv` (384 events) and `sample_data/lab_network_logs_with_errors.csv` (7 rows, 2 valid).
  Both were generated by `sample_data/generate_lab_logs.py` with a fixed seed. Every address is in the private lab range
  10.10.0.0/24 or the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which are never
  routed on the internet.
- No real network traffic was captured, uploaded or analyzed.
- The single live AbuseIPDB lookup was for **8.8.8.8** (Google Public DNS), to verify the production API key. That is a
  reputation query about a well-known public service, not traffic data.

**Professor access:** request an account at `https://network-security-monitor-6dim.onrender.com/accounts/register/`; the developer approves it as **Viewer** (read-only).

Production environment variables: `DJANGO_DEBUG=False`, `DJANGO_SECRET_KEY`, `DJANGO_ALLOWED_HOSTS`,
`DJANGO_CSRF_TRUSTED_ORIGINS`, `DATABASE_URL`, `ABUSEIPDB_API_KEY` (a separate production key),
`DJANGO_TRUSTED_PROXY_COUNT`, `DJANGO_SECURE_HSTS_SECONDS`, and optionally the `AXES_*` and `WEB_CONCURRENCY` / `GUNICORN_*` variables.
See `.env.example`.

## Security Notes

- **Secrets never live in code.** `.env` is git-ignored; only `.env.example` with placeholders is committed.
- **DEBUG defaults to off.** If DEBUG is off and `DJANGO_SECRET_KEY` is missing, the app refuses to start.
- **Production hardening is automatic when DEBUG is off:** HTTPS redirect, secure session and CSRF
  cookies, HSTS, `X-Frame-Options: DENY`, `nosniff`, and a same-origin referrer policy.
- The app connects to PostgreSQL with a **dedicated least-privilege role**, not the `postgres` superuser.
- Only **synthetic or authorized lab data** is used for log analysis. The sample files use only
  RFC 1918 (10.10.0.0/24) and RFC 5737 documentation addresses.
- **Uploaded CSV files are not stored.** They are validated, parsed into the database, and discarded.
  Values from the CSV are HTML-escaped wherever they are displayed.
- **Authentication and role-based authorization** on every page (see [Roles and Permissions](#roles-and-permissions)).
- **GitHub code scanning (CodeQL)** runs on every push. The first scan's alerts were traced and resolved: the lookup
  redirect now uses a server-built URL from a finding ID (no user-supplied URL), and two `clear-text-logging` alerts on
  the report checker were verified as false positives and dismissed with documented justification. See the development log.
- **Known gap:** there is no login rate limiting or account lockout yet. It should be added before
  public deployment (Phase 6).

## Testing

The test suite runs against PostgreSQL. Django creates and drops a temporary
`test_network_security_monitor` database. Current status: **260/260 passing**. The earlier 247-test suite was independently confirmed by the developer
from a macOS Terminal on 2026-12-04: all 247 tests passed in 30.684 seconds against PostgreSQL.

| Module | Covers |
|---|---|
| `test_settings.py` | DEBUG off by default, no hardcoded secret key, refusal to start without a key |
| `test_models.py` | Constraints, severity ordering, the status and verdict audit trail |
| `test_parsers.py` | File-level and row-level CSV validation |
| `test_detection.py` | Every detection rule, including false-positive scenarios |
| `test_views.py` | Dashboard data, findings filters (including dates), detail page evidence |
| `test_auth.py` | Login and logout, anonymous redirects, CSRF, roles and 403s, web upload validation, status and verdict changes |
| `test_abuseipdb.py` | Client: address filtering, caching, rate-limit pauses, error handling, stale fallback, key never logged |
| `test_ip_reputation_views.py` | Reputation page, lookup permissions, safe redirects, finding and list integration, no lookups on upload |
| `test_reports.py` | Safe Markdown renderer (XSS cases), `save_report` service and protocol, Reports pages, permissions, download |
| `test_report_skill.py` | Skill frontmatter (only read-only tools pre-approved), and every check in `check_report.py` including exit codes |
| `test_accounts.py` | Registration (public page, inactive role-less users, ignored escalation fields, password rules, reserved and duplicate names and emails, honeypot, CSRF), rate limits (per-IP attempts and accounts, pending cap), pending and rejected login messages, approval (admins only, Viewer/Analyst only, privilege stripping, rejection note, no re-decisions, read-only admin) |
| `test_production.py` | Login lockout (5th failure, per user and IP, reset, expiry, no stored passwords), proxy-aware client IP and spoofing, shared database cache across connections, CSP and no inline styles or scripts, production cookies, storage and limits, `DATABASE_URL` parsing |
| `test_mcp.py` | Agent account setup; every tool's service logic and permissions; end-to-end MCP protocol calls (tool list and annotations, structured output, schema validation, audit trail, error messages, no key leakage) |

AbuseIPDB tests use mocked responses and a reserved `.invalid` API URL, so the suite never contacts the
real service or uses quota.

```bash
python manage.py test
python manage.py check
# Production configuration audit:
DJANGO_DEBUG=False DJANGO_SECRET_KEY=<long-random> DJANGO_ALLOWED_HOSTS=example.com python manage.py check --deploy
```

## AI-Assisted Development

This project is developed with Claude Code acting as a development harness. Each phase's prompts,
decisions, commands, and verification results are recorded in
[`docs/claude-development-log.md`](docs/claude-development-log.md).
