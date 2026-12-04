# Phase 6: Production Security and Deployment Plan

**Status:** Step 1 (host-independent hardening) implemented and verified 2026-12-04; hosting details pending. Nothing has been purchased, pushed, or deployed.

### Developer decisions (2026-12-04)

| Decision | Choice |
|---|---|
| Hosting | **Course or FHSU-provided infrastructure.** Details to be supplied by the developer; §2 and §4.11 will be adapted. Render + Neon remains the free fallback. |
| Packages | **Approved:** `gunicorn`, `whitenoise`, `django-axes`, `dj-database-url`, `pip-audit` (dev only) |
| GitHub repository | **Public.** Push still requires separate approval. |
| MCP scope | **Local and development only.** The MCP server never connects to the production database. |
**Prepared:** 2026-12-04 · **Baseline:** commit `3abb4a9`, 202 tests passing on PostgreSQL.

## 1. Requirements review (professor's original list)

| # | Requirement | Status | Evidence / gap |
|---|---|---|---|
| 1 | Django web application framework | ✅ Done | Django 6.1.4 (`config/`, `monitor/`) |
| 2 | PostgreSQL database | ✅ Done locally | PostgreSQL 18.1, least-privilege `nsm_user`. **Production database still needed** (§4.6) |
| 3 | AbuseIPDB API integration | ✅ Done | Cached client, rate-limit pause, live key verified (Phase 3) |
| 4 | CSV log upload and parsing | ✅ Done | Web form + `import_logs`; row-level validation |
| 5 | Security monitoring dashboard | ✅ Done | Live counts, risk breakdown, recent findings and uploads |
| 6 | Findings with risk levels and status tracking | ✅ Done | 4 risk levels, 4 statuses, verdicts, audit trail |
| 7 | MCP server: alerts, review findings, check IPs, update statuses | ✅ Done | 6 tools over stdio; audited `mcp-agent` (Phase 4) |
| 8 | Reusable Agent Skill generating findings reports | ✅ Done | `security-findings-report`: 21/21 evaluation checks, plus the **live acceptance test (Option A) passed** on 2026-12-04 (`docs/acceptance-test/`) |
| 9 | Public deployment | ❌ **Missing** | This plan |
| 10 | Frequent Git commits | ⚠️ Partial | 12 local commits, one per phase step. **No GitHub remote yet**; the professor likely needs a repository link (§4.10) |
| 11 | Documentation of Claude Code usage | ✅ Done | `docs/claude-development-log.md`, README, skill evaluation |

### Gaps that block or weaken deployment

1. **Static files in production.** With `DEBUG=False`, Django does not serve CSS. Without WhiteNoise (or similar),
   the deployed site would load unstyled. *Blocking.*
2. **No production WSGI server** (`gunicorn`) in `requirements.txt`. *Blocking.*
3. **No login rate limiting.** Passwords can be guessed indefinitely. *Blocking for a public site.*
4. **Per-process cache.** The AbuseIPDB pause isn't shared between Gunicorn workers.
5. **Configuration via `DATABASE_URL`.** Hosts and managed databases provide a single URL; settings currently read separate `DB_*` variables.
6. **A way for the professor to access the site:** a read-only demo account, with credentials shared privately, plus synthetic data loaded.
7. **MCP and the deployed site.** The MCP server is a local stdio process; it needs a decision on whether it ever points at production (§4.7).
8. **Unknown rubric items.** If the course has a rubric (for example screenshots, a video, a minimum commit count or a presentation), those need checking against it.

## 2. Hosting recommendation (free tier)

Free-tier terms were checked on 2026-12-04 and change often. Re-check before creating accounts.

| Option | Web | PostgreSQL | Verdict |
|---|---|---|---|
| **Render (web) + Neon (database)** *(recommended)* | Free web service; sleeps after 15 min idle (~1 min cold start); 750 instance-hours/month | Neon Free: 1 GB per project, 100 CU-hours/month, scales to zero after 5 min, persistent | Free and persistent, Python and Postgres native. Cold starts are acceptable for a course demo. |
| Render web + Render Postgres | as above | Free DB **expires 30 days after creation** (14-day grace) | ❌ Would expire before or soon after grading |
| PythonAnywhere free | 1 web app, 512 MB disk | **MySQL only** on free; outbound internet restricted | ❌ Violates the PostgreSQL requirement, and AbuseIPDB calls would likely be blocked |
| GitHub Student Developer Pack credits (DigitalOcean, Azure for Students, etc.) | Always-on VM or app platform | Managed Postgres | Good if credits are available; more setup; may require billing details |
| Course or FHSU-provided infrastructure | ? | ? | **Preferred if available.** Ask the instructor. |

Neither recommended service should need a credit card for its free tier. If either asks for payment details, stop and check with the developer first.

## 3. Packages to add (approval required)

| Package | Purpose | Notes |
|---|---|---|
| `gunicorn` | Production WSGI server | Standard for Django on Render |
| `whitenoise` | Serve compressed, cache-busted static files | Fixes the unstyled-site blocker |
| `django-axes` | Login attempt limiting and lockout | Widely used and maintained; records attempts in PostgreSQL, so works across workers |
| `dj-database-url` | Parse `DATABASE_URL` | Optional; a small manual parser would also work |
| `pip-audit` *(dev only)* | Dependency vulnerability scan (PyPA tool) | Not deployed |

## 4. Work items

### 4.1 Login attempt rate limiting
- `django-axes`: lock out a **username + IP pair after 5 failures** for **30 minutes**, so an attacker can't lock out a real user from another network. Reset on successful login.
- Axes reads the client IP from the proxy header, configured for Render's proxy so all users don't share one IP.
- Locked-out page in the dashboard theme. Lockouts are visible in the admin (and could later appear on the dashboard as security events).
- Tests: the 6th failure is blocked, other users are unaffected, a successful login resets the count, lockout expires.

### 4.2 Shared AbuseIPDB rate-limit cache
- Switch `CACHES` to Django's **database cache** (`createcachetable`) in PostgreSQL. No extra service (Redis would be another paid or free account), and it's shared by all workers.
- Keep local-memory caching for tests.
- Test: a pause set by one process is seen by another.

### 4.3 Web server upload size limits
- Render terminates TLS at its own proxy and offers **no `client_max_body_size` setting**, so the app-level controls are the enforcement layer:
  - the existing `SizeLimitedUploadHandler` discards oversized files while streaming;
  - `DATA_UPLOAD_MAX_MEMORY_SIZE` (non-file fields) set to 1 MB;
  - `DATA_UPLOAD_MAX_NUMBER_FIELDS` kept at the default;
  - Gunicorn `--limit-request-line` and `--limit-request-field_size` for header limits, and `--timeout 60`.
- If hosting moves to a VM: nginx `client_max_body_size 6m;` in front of Gunicorn (template in `deploy/`).

### 4.4 Production environment variables (set in the host dashboard; never committed)

| Variable | Production value |
|---|---|
| `DJANGO_DEBUG` | `False` |
| `DJANGO_SECRET_KEY` | New 50+ character random key, different from development |
| `DJANGO_ALLOWED_HOSTS` | `<app>.onrender.com` |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | `https://<app>.onrender.com` |
| `DATABASE_URL` | Neon connection string (`sslmode=require`), for the **app role**, not the owner |
| `ABUSEIPDB_API_KEY` | A **separate key** from development, so production quota and revocation are independent |
| `DJANGO_SECURE_HSTS_SECONDS` | Start at `3600`; raise to `31536000` after verifying HTTPS |
| `MCP_AGENT_USERNAME` | `mcp-agent` (only if MCP is used against production) |
| `PYTHON_VERSION` | Pin to the version Render supports closest to 3.14 (to verify) |

### 4.5 HTTPS and secure cookies
Already implemented when `DEBUG=False`:
- `SECURE_SSL_REDIRECT`;
- `SESSION_COOKIE_SECURE` and `CSRF_COOKIE_SECURE`;
- HSTS;
- `SECURE_PROXY_SSL_HEADER` for Render's proxy.

Still to add:
- `SESSION_COOKIE_NAME` with the `__Secure-` prefix;
- a Content Security Policy. The pages use no inline scripts and one stylesheet, so a strict `default-src 'self'` is feasible. The reputation gauge's inline `style` width needs either a CSS-class approach or `style-src 'self' 'unsafe-inline'`.

Verify after deploying:
- `curl -I` shows HSTS, the CSP, `X-Frame-Options: DENY` and Secure cookies;
- an external check with Mozilla Observatory.

### 4.6 PostgreSQL production configuration
- Neon project in a US region near Render's region.
- Two roles:
  - an **owner/migration** role, used only to run `migrate`;
  - an **app role** with only the table privileges the app needs.
- `DATABASE_URL` with `sslmode=require`.
- Neon closes idle compute, so: `CONN_MAX_AGE=60` with `CONN_HEALTH_CHECKS=True`, or Neon's pooled endpoint with `CONN_MAX_AGE=0`.
- Migrations run in Render's build or pre-deploy command.
- Backups: Neon's point-in-time restore window on the free plan is limited. Export a `pg_dump` before grading.
- Load **synthetic data only** (`sample_data/`) on production.

### 4.7 MCP permission and audit-trail verification
- Recommended: **MCP stays local (stdio) against the development database.** No remote MCP endpoint is exposed on the public site, so there's nothing to authenticate on the internet.
- *Decided:* MCP is **not** connected to production. Demonstrate the MCP server and skill locally against the development database.
- Pre-deploy verification, scripted and recorded in the log:
  - `mcp-agent` has no usable password, isn't staff or superuser, is in the Analyst group, and lacks `confirm_attack` and all delete permissions;
  - an `update_finding_status` call creates an audit row with user, actor and explanation;
  - the six tools' annotations are unchanged;
  - `save_report` leaves findings untouched.

### 4.8 Dependency vulnerability checks
- `pip-audit -r requirements.txt` before deployment; fix or document every finding.
- Remove unused packages from `requirements.txt` if any are found.
- After the GitHub push: enable **Dependabot alerts** and **secret scanning** (free on GitHub).

### 4.9 Final Django deployment checks (all must pass before go-live)
- `python manage.py check --deploy`, with production environment values, is clean apart from the documented `W021` (HSTS preload is opt-in).
- The full test suite on PostgreSQL; `makemigrations --check`; `collectstatic` succeeds.
- A fresh-database rehearsal: `migrate` builds the roles, then `setup_mcp_agent` and `import_logs` run on an empty database.
- After deployment, a smoke test:
  - login, every page, CSV upload and detection, status change, report view;
  - the 404 and 403 pages;
  - lockout after 5 bad passwords;
  - static CSS served;
  - no `DEBUG` traceback pages.

### 4.10 GitHub repository preparation
- **Full-history secret scan:** already clean for all three secrets; repeat right before pushing.
- Confirm `.gitignore` covers `.env`, `reports/`, `db.sqlite3` and `.claude/settings.local.json`.
- README additions:
  - deployment section;
  - live URL;
  - how to obtain demo access (privately);
  - architecture diagram (optional).
- *Decided:* **public** repository. Only synthetic data is committed, and the history is free of secrets, verified
  again immediately before the push. Because it's public, also check that the commits contain no personal data beyond
  the author name and email Git records.
  - **Check before pushing:** Git records the author email on every commit. If the developer prefers not to publish
    their university email, set up a GitHub `noreply` address and rewrite the author emails before the first push.
    This rewrites history, so it must happen before anything is pushed.
- Add `render.yaml` (infrastructure as code) and `.python-version`.
- **Push requires explicit approval.**

### 4.11 Public website hosting (requires approval)

The developer creates the Render and Neon accounts; credentials are entered only in their dashboards. Then:
1. Connect Render to the GitHub repository.
2. Set the environment variables.
3. Deploy. The build runs `pip install`, `collectstatic` and `migrate`.
4. Create the admin account with `createsuperuser` in the Render shell, typed by the developer.
5. Create a **Viewer** demo account for the professor, with its password shared privately and not in the repository.
6. Run `setup_mcp_agent` if needed.
7. Import the synthetic sample data.
8. Run the smoke test (§4.9) and record the results in the development log.

## 5. Proposed order of work
1. Add packages (after approval) and production settings: §4.1–4.6.
2. Tests, `pip-audit`, deploy checks: §4.8–4.9.
3. Option A acceptance run of the skill (developer).
4. GitHub preparation and push (after approval): §4.10.
5. Hosting accounts and deploy (after approval): §4.11.
6. Final documentation update with the live URL and smoke-test results.
