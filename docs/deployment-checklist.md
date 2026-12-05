# Final Deployment Checklist and Requirements Review

**Prepared:** 2026-12-04 · **Baseline:** `54e4002` on GitHub (18 commits), 247 tests passing on PostgreSQL
**Status:** deployed and verified 2026-12-05 at https://network-security-monitor-6dim.onrender.com. **Nothing will be deployed or purchased without the developer's approval.**
Background and rationale: [`deployment-plan.md`](deployment-plan.md).

## 1. Requirements review (professor's original list)

| # | Requirement | Status | Evidence |
|---|---|---|---|
| 1 | Django web application framework | ✅ | Django 6.1.4 |
| 2 | PostgreSQL database | ✅ local | PostgreSQL 18.1; production database follows the hosting decision (§3) |
| 3 | AbuseIPDB API integration | ✅ | Cached client, rate-limit handling, live key verified (Phase 3) |
| 4 | CSV network log uploading and parsing | ✅ | Web upload and `import_logs`; row-level validation |
| 5 | Security monitoring dashboard | ✅ | Live counts, risk breakdown, recent findings and uploads |
| 6 | Findings with risk levels and status tracking | ✅ | 4 risk levels, 4 statuses, verdicts, audit trail |
| 7 | MCP server: alerts, review findings, check IPs, update statuses | ✅ | 6 tools, audited `mcp-agent` (Phase 4) |
| 8 | Reusable Agent Skill that generates findings reports | ✅ | 21/21 evaluation checks; live acceptance test passed (`docs/acceptance-test/`) |
| 9 | **Public deployment** | ❌ **Remaining** | Blocked only on the hosting decision (§3) |
| 10 | Frequent Git commits | ✅ | 18 commits, pushed to the public repository `Hstokes-coder/NetworkSecurityMonitor` |
| 11 | Documentation of Claude Code usage | ✅ | `docs/claude-development-log.md`, README, evaluations |

**Remaining requirement: public deployment only.** No new features are needed. The self-service account request
feature already provides a way for the professor to get access without sharing a password (§8).

**Open questions for the developer** (not features):
- Does the course have a rubric, or submission items beyond the list above (for example a demo video, screenshots,
  or a written report)? These should be checked before the deadline.
- Which hosting is available from the course or FHSU (§3)?

## 2. Pre-deployment: code and repository

- [x] All tests pass on PostgreSQL (247/247; independently confirmed by the developer in 30.684 s)
- [x] `check --deploy` with production settings: only W021 (HSTS preload, a deliberate opt-in)
- [x] `pip-audit`: no known vulnerabilities (runtime requirements and full environment)
- [x] No credentials or personal data in Git history (217 file versions scanned); noreply identity only
- [x] Public repository; secret scanning, push protection and Dependabot alerts enabled; 0 open alerts
- [x] Fresh-clone rehearsal: check clean, no missing migrations, all tests pass with no `.env`
- [x] Pre-rewrite history backup kept private: outside the repository, mode 600, `*.bundle` git-ignored
- [x] Optional repository hardening still off (developer's choice): Dependabot security updates, CodeQL code scanning,
      private vulnerability reporting, `main` branch ruleset (block force-push and deletion) **Done:** all enabled 2026-12-04, plus CodeQL alerts resolved (0 open).

## 3. Hosting decision (needs developer approval)

- [-] Developer supplies the course or FHSU hosting details: type (VM, shell or control panel), Python and Gunicorn
      support, PostgreSQL availability, public URL and HTTPS, access method **Superseded:** the developer chose Render + Neon instead.
- [x] **Decided 2026-12-04: Render (web) + Neon (PostgreSQL) free tiers** (developer approved). Terms re-verified on the
      providers' own docs; step-by-step runbook: [`deployment-render-neon.md`](deployment-render-neon.md)
- [x] **Developer approval to deploy** recorded in the development log **Done:** recorded in the development log.

## 4. Production configuration (set on the host only; never committed)

- [x] `DJANGO_DEBUG=False`
- [x] `DJANGO_SECRET_KEY`: newly generated, 50+ characters, different from development
- [x] `DJANGO_ALLOWED_HOSTS` and `DJANGO_CSRF_TRUSTED_ORIGINS` (`https://…`) for the real domain
- [x] `DATABASE_URL` for the **app role** (not the owner), with `sslmode=require`
- [x] `ABUSEIPDB_API_KEY`: a **separate production key**
- [x] `DJANGO_TRUSTED_PROXY_COUNT`: number of reverse proxies (nginx = 1; check with the PaaS) **Done:** **3** on Render (client, Cloudflare, Render internal), measured from the access log and verified live.
- [x] `DJANGO_SECURE_HSTS_SECONDS=3600` at first; raise to `31536000` after HTTPS is verified **Done:** raised to `31536000` after HTTPS verification; confirmed live.
- [x] Optional: `WEB_CONCURRENCY`, `GUNICORN_TIMEOUT`, `AXES_*`, `REGISTRATION_*` **Done:** `WEB_CONCURRENCY=2`.

## 5. Database

- [x] Create two roles: owner/migration and a least-privilege **app** role **Done:** `neondb_owner` for migrations; `nsm_app` (row-level only, verified: CREATE/DROP/ALTER/TRUNCATE denied).
- [x] `python manage.py migrate` (this also creates the role groups) **Done:** 35 migrations via `deploy/neon_admin.py`.
- [x] `python manage.py createcachetable` (shared cache for the AbuseIPDB pause and registration limits)
- [x] `python manage.py createsuperuser`, typed by the developer; never in chat **Done:** typed by the developer in their own Terminal.
- [x] `python manage.py import_logs sample_data/lab_network_logs.csv`: **synthetic data only** **Done:** 384 events, 5 findings; all lab or documentation addresses.
- [x] **Do not** run `setup_mcp_agent` in production: the MCP server is local-only by decision **Done:** not run; production has no `mcp-agent` account.
- [x] Take a backup (`pg_dump`) before grading **Done:** baseline and final `pg_dump` (mode 600, git-ignored); the final one was restore-tested.

## 6. Application server

- [x] `pip install -r requirements.txt` (not `requirements-dev.txt`)
- [x] `python manage.py collectstatic --noinput`
- [x] `gunicorn -c gunicorn.conf.py config.wsgi` behind HTTPS
- [-] On a VM: nginx from `deploy/nginx.conf.example` (`client_max_body_size 6m`, overwrite `X-Forwarded-For`) **Not applicable on Render.**

## 7. Post-deployment verification (smoke test)

- [x] HTTPS only: HTTP redirects to HTTPS, and the HSTS header is present
- [x] Headers: strict CSP, `X-Frame-Options: DENY`, `nosniff`, `__Secure-` cookies that are Secure and HttpOnly
- [x] Static CSS loads with hashed file names
- [x] Anonymous access redirects to login; a missing page returns 404 with no traceback
- [x] Sign in as the superuser; every page loads
- [x] Upload the sample CSV: 5 findings appear; change a status and see the audit entry **Done:** T1 (partial upload 2 of 7, duplicate rejected) and T2 (Open → Investigating, audited).
- [x] Login lockout on the 5th bad password (HTTP 429) **Done:** per real client IP; forged `X-Forwarded-For` ignored.
- [x] Account request works, then shows "awaiting approval", then approval as Viewer allows access **Done:** T5 (approved as Viewer, Upload blocked with 403, test account then deactivated).
- [~] Registration rate limit returns HTTP 429 after the limit **Covered by automated tests;** not exercised live, to avoid blocking registrations from the developer's network.
- [x] An IP reputation lookup works with the production key (one lookup only) **Done:** T3 (8.8.8.8, one lookup; private 10.10.0.5 refused; cache hit made no second lookup).
- [~] Reports page renders an existing report **Not applicable in production:** reports come from the local-only MCP server. T4 verified the empty state, search, and 404 for a missing report.
- [ ] Optional: external header scan (for example Mozilla Observatory)

## 8. Professor access

- [ ] Professor requests an account at `/accounts/register/`
- [ ] Developer approves it as **Viewer** (read-only) on the Account Requests page
- No password is shared by email or chat.

## 9. Documentation and submission

- [x] README: live URL https://network-security-monitor-6dim.onrender.com
- [x] Development log: hosting choice, deployment steps and smoke-test results
- [ ] Commit and push (developer approval for each push)
- [ ] Course submission items, if any (see the open questions in §1)

## 10. Rollback and after launch

- **Rollback:** redeploy the previous Git commit, or stop the service. The database can be restored from the
  pre-grading `pg_dump`.
- Watch Dependabot alerts, and re-run `pip-audit` before any later redeploy.
- After grading, the developer may delete `~/network_security_monitor-pre-email-rewrite.bundle`, which holds the
  pre-rewrite history with the university email.
